"""Reproducible experiment runner for the paper's measured results."""

from __future__ import annotations

import argparse
import csv
import json
import math
import platform
import random
import statistics
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter_ns
from typing import Any, Callable, Iterable, Mapping

import cryptography

from .attack import PaddingOracleAttacker
from .tokens import (
    AES_BLOCK_BYTES,
    AuthenticationError,
    EtMCodec,
    GCMCodec,
    InvalidTokenError,
    PaddingError,
    PayloadError,
    TokenError,
    VulnerableCBCCodec,
    b64url_encode,
    classify_token_error,
    deterministic_keys,
    pkcs7_pad,
    serialize_payload,
    split_token,
)


SEED = 20260619


@dataclass(frozen=True)
class ExperimentProfile:
    attack_trials: dict[int, int]
    mutations: int
    benchmark_rounds: int
    benchmark_iterations: int
    benchmark_warmup: int


PROFILES = {
    "quick": ExperimentProfile({2: 1, 4: 1, 8: 1, 16: 1}, 100, 2, 500, 100),
    "full": ExperimentProfile({2: 10, 4: 10, 8: 10, 16: 5}, 1000, 5, 10_000, 1_000),
}


def make_payload(blocks: int) -> dict[str, Any]:
    """Construct canonical JSON whose PKCS#7-padded form has exactly blocks blocks."""
    if blocks not in {2, 4, 8, 16}:
        raise ValueError("supported block counts are 2, 4, 8, and 16")
    base = {"f": "", "r": "user", "u": 1}
    for filler_length in range(blocks * AES_BLOCK_BYTES):
        payload = dict(base, f="x" * filler_length)
        if len(pkcs7_pad(serialize_payload(payload))) == blocks * AES_BLOCK_BYTES:
            return payload
    raise AssertionError(f"could not construct a {blocks}-block payload")


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return math.nan
    position = (len(ordered) - 1) * p
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] * (upper - position) + ordered[upper] * (position - lower)


def summarize(values: Iterable[float]) -> dict[str, float]:
    samples = list(values)
    return {
        "count": float(len(samples)),
        "mean": statistics.fmean(samples),
        "median": statistics.median(samples),
        "stdev": statistics.stdev(samples) if len(samples) > 1 else 0.0,
        "min": min(samples),
        "max": max(samples),
        "p95": percentile(samples, 0.95),
    }


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def run_attacks(codec: VulnerableCBCCodec, profile: ExperimentProfile) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for blocks, trials in profile.attack_trials.items():
        payload = make_payload(blocks)
        expected = serialize_payload(payload)
        for trial in range(1, trials + 1):
            iv = bytes(((SEED + blocks * 31 + trial * 17 + index) % 256) for index in range(16))
            token = codec.encrypt(payload, iv=iv)
            result = PaddingOracleAttacker(codec.has_valid_padding).recover(token)
            rows.append(
                {
                    "blocks": blocks,
                    "trial": trial,
                    "plaintext_bytes": len(expected),
                    "queries": result.queries,
                    "elapsed_seconds": f"{result.elapsed_seconds:.9f}",
                    "modeled_5ms_seconds": f"{result.elapsed_seconds + result.queries * 0.005:.9f}" if blocks == 4 else "",
                    "exact_match": result.plaintext == expected,
                }
            )
    return rows


def mutate_token(token: str, prefix: str, rng: random.Random) -> str:
    body = bytearray(split_token(token, prefix).body)
    byte_index = rng.randrange(len(body))
    body[byte_index] ^= 1 << rng.randrange(8)
    return prefix + b64url_encode(bytes(body))


def run_mutations(codecs: Mapping[str, Any], count: int) -> list[dict[str, Any]]:
    rng = random.Random(SEED)
    rows: list[dict[str, Any]] = []
    payload = make_payload(4)
    for name, codec in codecs.items():
        original = codec.encrypt(payload)
        classifications: Counter[str] = Counter()
        accepted = 0
        for _ in range(count):
            mutated = mutate_token(original, codec.prefix, rng)
            try:
                codec.decrypt(mutated)
                accepted += 1
                classifications["accepted"] += 1
            except TokenError as exc:
                classifications[classify_token_error(exc)] += 1
        rows.append(
            {
                "scheme": name,
                "mutations": count,
                "accepted": accepted,
                "rejected": count - accepted,
                "acceptance_rate": f"{accepted / count:.9f}",
                "classifications": json.dumps(dict(sorted(classifications.items())), separators=(",", ":")),
            }
        )
    return rows


def _time_operation(operation: Callable[[], Any], iterations: int) -> float:
    started = perf_counter_ns()
    for _ in range(iterations):
        operation()
    return (perf_counter_ns() - started) / iterations


def run_benchmarks(codecs: Mapping[str, Any], profile: ExperimentProfile) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for blocks in (2, 4, 8, 16):
        payload = make_payload(blocks)
        for scheme, codec in codecs.items():
            token = codec.encrypt(payload)
            for _ in range(profile.benchmark_warmup):
                codec.encrypt(payload)
                codec.decrypt(token)
            for round_index in range(1, profile.benchmark_rounds + 1):
                enc_ns = _time_operation(lambda: codec.encrypt(payload), profile.benchmark_iterations)
                dec_ns = _time_operation(lambda: codec.decrypt(token), profile.benchmark_iterations)
                rows.extend(
                    [
                        {"scheme": scheme, "blocks": blocks, "round": round_index, "operation": "encrypt", "ns_per_op": f"{enc_ns:.3f}"},
                        {"scheme": scheme, "blocks": blocks, "round": round_index, "operation": "decrypt", "ns_per_op": f"{dec_ns:.3f}"},
                    ]
                )
    return rows


def run_sizes(codecs: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for blocks in (2, 4, 8, 16):
        payload = make_payload(blocks)
        plaintext_bytes = len(serialize_payload(payload))
        for scheme, codec in codecs.items():
            token = codec.encrypt(payload)
            body = split_token(token, codec.prefix).body
            rows.append(
                {
                    "scheme": scheme,
                    "blocks": blocks,
                    "plaintext_bytes": plaintext_bytes,
                    "raw_token_bytes": len(body),
                    "encoded_token_chars": len(token),
                }
            )
    return rows


def aggregate_results(output_dir: Path) -> None:
    attack_rows = list(csv.DictReader((output_dir / "attack_trials.csv").open(encoding="utf-8")))
    benchmark_rows = list(csv.DictReader((output_dir / "benchmark_trials.csv").open(encoding="utf-8")))
    summaries: list[dict[str, Any]] = []
    for blocks in (2, 4, 8, 16):
        selected = [row for row in attack_rows if int(row["blocks"]) == blocks]
        for metric in ("queries", "elapsed_seconds"):
            values = [float(row[metric]) for row in selected]
            summaries.append({"category": "attack", "group": str(blocks), "metric": metric, **summarize(values)})
        if blocks == 4:
            values = [float(row["modeled_5ms_seconds"]) for row in selected]
            summaries.append({"category": "attack", "group": "4", "metric": "modeled_5ms_seconds", **summarize(values)})
    for scheme in ("CBC", "CBC+HMAC", "GCM"):
        for blocks in (2, 4, 8, 16):
            for operation in ("encrypt", "decrypt"):
                values = [
                    float(row["ns_per_op"])
                    for row in benchmark_rows
                    if row["scheme"] == scheme and int(row["blocks"]) == blocks and row["operation"] == operation
                ]
                summaries.append(
                    {
                        "category": "benchmark",
                        "group": f"{scheme}:{blocks}",
                        "metric": operation + "_ns_per_op",
                        **summarize(values),
                    }
                )
    write_csv(output_dir / "summary.csv", summaries)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="quick")
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    args = parser.parse_args(argv)
    profile = PROFILES[args.profile]
    args.output_dir.mkdir(parents=True, exist_ok=True)

    enc_key, mac_key = deterministic_keys()
    cbc = VulnerableCBCCodec(enc_key)
    codecs = {"CBC": cbc, "CBC+HMAC": EtMCodec(enc_key, mac_key), "GCM": GCMCodec(enc_key)}

    write_csv(args.output_dir / "attack_trials.csv", run_attacks(cbc, profile))
    write_csv(args.output_dir / "mutation_trials.csv", run_mutations(codecs, profile.mutations))
    write_csv(args.output_dir / "benchmark_trials.csv", run_benchmarks(codecs, profile))
    write_csv(args.output_dir / "token_sizes.csv", run_sizes(codecs))
    aggregate_results(args.output_dir)
    metadata = {
        "profile": args.profile,
        "seed": SEED,
        "python": sys.version,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cryptography": cryptography.__version__,
        "profile_settings": asdict(profile),
        "note": "The 5 ms delay result is modeled as measured CPU time plus query_count * 0.005 seconds.",
    }
    (args.output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Experiment profile '{args.profile}' completed in {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
