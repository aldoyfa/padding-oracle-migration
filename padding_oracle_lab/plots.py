"""Generate publication-ready figures from experiment CSV files."""

from __future__ import annotations

import argparse
import csv
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch


COLORS = {"CBC": "#4C78A8", "CBC+HMAC": "#F58518", "GCM": "#54A24B"}


def read_csv(path: Path):
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def save(fig, output: Path) -> None:
    fig.tight_layout()
    fig.savefig(output, dpi=300, bbox_inches="tight")
    plt.close(fig)


def attack_figures(results: Path, figures: Path) -> None:
    rows = read_csv(results / "attack_trials.csv")
    grouped = defaultdict(list)
    elapsed = defaultdict(list)
    for row in rows:
        blocks = int(row["blocks"])
        grouped[blocks].append(float(row["queries"]))
        elapsed[blocks].append(float(row["elapsed_seconds"]))
    xs = sorted(grouped)

    fig, ax = plt.subplots(figsize=(3.45, 2.35))
    ax.plot(xs, [statistics.median(grouped[x]) for x in xs], marker="o", color=COLORS["CBC"])
    ax.set(xlabel="Ciphertext blocks", ylabel="Median oracle queries", xticks=xs)
    ax.grid(axis="y", alpha=0.25)
    save(fig, figures / "attack_queries.png")

    fig, ax = plt.subplots(figsize=(3.45, 2.35))
    ax.plot(xs, [statistics.median(elapsed[x]) for x in xs], marker="s", color="#B279A2")
    ax.set(xlabel="Ciphertext blocks", ylabel="Median recovery time (s)", xticks=xs)
    ax.grid(axis="y", alpha=0.25)
    save(fig, figures / "attack_time.png")


def benchmark_figure(results: Path, figures: Path) -> None:
    rows = read_csv(results / "benchmark_trials.csv")
    grouped = defaultdict(list)
    for row in rows:
        if int(row["blocks"]) == 8:
            grouped[(row["scheme"], row["operation"])].append(float(row["ns_per_op"]) / 1000)
    schemes = ["CBC", "CBC+HMAC", "GCM"]
    width = 0.35
    fig, ax = plt.subplots(figsize=(3.45, 2.45))
    positions = range(len(schemes))
    for offset, operation in [(-width / 2, "encrypt"), (width / 2, "decrypt")]:
        ax.bar(
            [x + offset for x in positions],
            [statistics.median(grouped[(scheme, operation)]) for scheme in schemes],
            width,
            label=operation.capitalize(),
        )
    ax.set_xticks(list(positions), schemes)
    ax.set_ylabel("Median time (microseconds/op)")
    ax.legend(frameon=False, fontsize=8)
    ax.grid(axis="y", alpha=0.25)
    save(fig, figures / "crypto_benchmark_8_blocks.png")


def size_figure(results: Path, figures: Path) -> None:
    rows = read_csv(results / "token_sizes.csv")
    schemes = ["CBC", "CBC+HMAC", "GCM"]
    fig, ax = plt.subplots(figsize=(3.45, 2.45))
    for scheme in schemes:
        selected = sorted((int(r["blocks"]), int(r["encoded_token_chars"])) for r in rows if r["scheme"] == scheme)
        ax.plot([x for x, _ in selected], [y for _, y in selected], marker="o", label=scheme, color=COLORS[scheme])
    ax.set(xlabel="CBC-equivalent payload blocks", ylabel="Encoded token length (chars)", xticks=[2, 4, 8, 16])
    ax.legend(frameon=False, fontsize=8)
    ax.grid(axis="y", alpha=0.25)
    save(fig, figures / "token_size.png")


def _flow_box(ax, x, y, width, height, text, shade="#F2F2F2", fontsize=7):
    box = FancyBboxPatch(
        (x, y), width, height,
        boxstyle="round,pad=0.012,rounding_size=0.018",
        linewidth=0.9, edgecolor="black", facecolor=shade, zorder=2,
    )
    ax.add_patch(box)
    ax.text(
        x + width / 2, y + height / 2, text,
        ha="center", va="center", fontsize=fontsize, color="black", zorder=3,
    )
    return box


def design_figures(figures: Path) -> None:
    # Vulnerable validation flow.
    fig, ax = plt.subplots(figsize=(3.45, 2.18))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    labels = ["Cookie\ndecode", "AES-CBC\ndecrypt", "PKCS#7\nunpad", "JSON\nparse", "Session\nchecks"]
    xs = [0.015, 0.211, 0.407, 0.603, 0.799]
    box_w, box_h, box_y = 0.166, 0.205, 0.62
    for i, (label, x) in enumerate(zip(labels, xs)):
        shade = "#E8E8E8" if i in (1, 2, 3) else "#F5F5F5"
        _flow_box(ax, x, box_y, box_w, box_h, label, shade=shade)
        if i < len(labels) - 1:
            ax.add_patch(FancyArrowPatch(
                (x + box_w, box_y + box_h / 2),
                (xs[i + 1], box_y + box_h / 2),
                arrowstyle="-|>", mutation_scale=8, linewidth=0.8,
                color="black", shrinkA=1, shrinkB=1, zorder=4,
            ))
    unpad_x = xs[2] + box_w / 2
    json_x = xs[3] + box_w / 2
    for x in (unpad_x, json_x):
        ax.add_patch(FancyArrowPatch(
            (x, box_y), (x, 0.39),
            arrowstyle="-|>", mutation_scale=8, linewidth=0.8,
            color="black", shrinkA=1, shrinkB=1, zorder=1,
        ))
    ax.text(unpad_x, 0.30, "403\ninvalid_padding", ha="center", va="center", fontsize=6.8)
    ax.text(json_x, 0.30, "422\ninvalid_payload", ha="center", va="center", fontsize=6.8)
    ax.text(0.5, 0.075, "The two responses expose a padding-validity oracle", ha="center", fontsize=7.2)
    save(fig, figures / "vulnerable_validation_flow.png")

    # Migration comparison with independent lanes.
    fig, ax = plt.subplots(figsize=(3.45, 2.35))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    ax.text(0.24, 0.93, "Legacy CBC", fontsize=8, fontweight="bold", ha="center")
    ax.text(0.75, 0.93, "Migrated GCM", fontsize=8, fontweight="bold", ha="center")
    _flow_box(ax, 0.02, 0.62, 0.19, 0.18, "IV +\nciphertext", shade="#F2F2F2")
    _flow_box(ax, 0.28, 0.62, 0.19, 0.18, "Decrypt, then\nvalidate", shade="#E5E5E5")
    ax.add_patch(FancyArrowPatch(
        (0.21, 0.71), (0.28, 0.71),
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8, color="black", zorder=4,
    ))
    ax.text(0.245, 0.50, "Unauthenticated input\nreaches decryption", ha="center", fontsize=6.6)

    _flow_box(ax, 0.53, 0.70, 0.19, 0.18, "nonce + CT\n+ tag", shade="#F2F2F2")
    _flow_box(ax, 0.79, 0.70, 0.18, 0.18, "Verify tag", shade="#E5E5E5")
    ax.add_patch(FancyArrowPatch(
        (0.72, 0.79), (0.79, 0.79),
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8, color="black", zorder=4,
    ))
    _flow_box(ax, 0.66, 0.25, 0.27, 0.18, "Parse JSON and\nvalidate session", shade="#F2F2F2")
    ax.add_patch(FancyArrowPatch(
        (0.88, 0.70), (0.80, 0.43),
        connectionstyle="angle3,angleA=-90,angleB=0",
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8,
        color="black", shrinkA=2, shrinkB=2, zorder=1,
    ))
    ax.text(0.75, 0.54, "Plaintext is released only\nafter tag verification", ha="center", fontsize=6.6)
    save(fig, figures / "migration_validation_flow.png")

    # CBC block manipulation. All data paths meet at one XOR node.
    fig, ax = plt.subplots(figsize=(3.45, 2.25))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    _flow_box(ax, 0.04, 0.70, 0.25, 0.17, r"$C'_{i-1}$  (crafted)", shade="#F2F2F2", fontsize=7.2)
    _flow_box(ax, 0.39, 0.70, 0.22, 0.17, r"$C_i$  (target)", shade="#E6E6E6", fontsize=7.2)
    _flow_box(ax, 0.39, 0.39, 0.22, 0.17, r"$D_K(C_i)$", shade="#F2F2F2", fontsize=8)
    xor_center = (0.70, 0.475)
    xor = plt.Circle(xor_center, 0.046, facecolor="white", edgecolor="black", linewidth=0.9, zorder=3)
    ax.add_patch(xor)
    ax.text(*xor_center, r"$\oplus$", ha="center", va="center", fontsize=10, zorder=4)
    _flow_box(ax, 0.79, 0.39, 0.18, 0.17, r"$P'_i$", shade="#E6E6E6", fontsize=8)
    ax.add_patch(FancyArrowPatch(
        (0.50, 0.70), (0.50, 0.56),
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8, color="black", zorder=4,
    ))
    ax.add_patch(FancyArrowPatch(
        (0.61, 0.475), (xor_center[0] - 0.046, xor_center[1]),
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8, color="black", zorder=4,
    ))
    ax.add_patch(FancyArrowPatch(
        (0.29, 0.785), (xor_center[0], xor_center[1] + 0.046),
        connectionstyle="angle3,angleA=0,angleB=90",
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8,
        color="black", shrinkA=2, shrinkB=1, zorder=1,
    ))
    ax.add_patch(FancyArrowPatch(
        (xor_center[0] + 0.046, xor_center[1]), (0.79, 0.475),
        arrowstyle="-|>", mutation_scale=8, linewidth=0.8, color="black", zorder=4,
    ))
    ax.text(
        0.5, 0.14,
        r"The oracle reports whether the suffix of $P'_i$ has valid PKCS#7 padding",
        ha="center", fontsize=7.0,
    )
    save(fig, figures / "cbc_block_manipulation.png")


def latex_equations(figures: Path) -> None:
    equations = {
        "eq_cbc_encrypt.png": r"$C_0 = IV,\qquad C_i = E_K\!\left(P_i \oplus C_{i-1}\right)$",
        "eq_cbc_decrypt.png": r"$P_i = D_K\!\left(C_i\right) \oplus C_{i-1}$",
        "eq_pkcs7.png": r"$P^{*}=P\parallel[k]^k,\qquad k=16-(n\ \mathrm{mod}\ 16),\ n=|P|$",
        "eq_intermediate.png": r"$I_i=D_K\!\left(C_i\right),\qquad P_i=I_i\oplus C_{i-1}$",
        "eq_crafted.png": r"$C'_{i-1}[j]=I_i[j]\oplus p$",
        "eq_gcm.png": r"$(C,T)=\mathrm{GCM.Enc}_{K}(N,P,A)$",
    }
    for filename, formula in equations.items():
        fig, ax = plt.subplots(figsize=(3.05, 0.42))
        ax.axis("off")
        ax.text(0.5, 0.5, formula, ha="center", va="center", fontsize=10.5)
        fig.savefig(
            figures / filename,
            dpi=300,
            transparent=True,
            bbox_inches="tight",
            pad_inches=0.01,
        )
        plt.close(fig)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=Path("results"))
    parser.add_argument("--output-dir", type=Path, default=Path("figures"))
    args = parser.parse_args(argv)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.titlesize": 9, "axes.labelsize": 8})
    attack_figures(args.results, args.output_dir)
    benchmark_figure(args.results, args.output_dir)
    size_figure(args.results, args.output_dir)
    design_figures(args.output_dir)
    latex_equations(args.output_dir)
    print(f"Figures written to {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
