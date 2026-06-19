"""Adaptive chosen-ciphertext attack against the intentionally vulnerable codec."""

from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import Callable

from .tokens import AES_BLOCK_BYTES, CBC_PREFIX, b64url_encode, pkcs7_unpad, split_token


Oracle = Callable[[str], bool]


@dataclass(frozen=True)
class AttackResult:
    plaintext: bytes
    padded_plaintext: bytes
    queries: int
    elapsed_seconds: float
    blocks_recovered: int


class AttackFailure(RuntimeError):
    """The oracle did not yield a consistent candidate for a byte."""


class PaddingOracleAttacker:
    def __init__(self, oracle: Oracle):
        self._oracle = oracle
        self._queries = 0

    def _query(self, token: str) -> bool:
        self._queries += 1
        return bool(self._oracle(token))

    @staticmethod
    def _token(iv: bytes, ciphertext: bytes) -> str:
        return CBC_PREFIX + b64url_encode(iv + ciphertext)

    def _recover_block(self, target: bytes, original_previous: bytes) -> bytes:
        intermediate = bytearray(AES_BLOCK_BYTES)
        crafted = bytearray(AES_BLOCK_BYTES)

        for pad_value in range(1, AES_BLOCK_BYTES + 1):
            position = AES_BLOCK_BYTES - pad_value
            for index in range(position + 1, AES_BLOCK_BYTES):
                crafted[index] = intermediate[index] ^ pad_value

            found: int | None = None
            for candidate in range(256):
                crafted[position] = candidate
                valid = self._query(self._token(bytes(crafted), target))
                if not valid:
                    continue

                if pad_value == 1:
                    confirmation = bytearray(crafted)
                    confirmation[position - 1] ^= 1
                    if not self._query(self._token(bytes(confirmation), target)):
                        continue

                found = candidate ^ pad_value
                break

            if found is None:
                raise AttackFailure(f"no padding candidate found at byte {position}")
            intermediate[position] = found

        return bytes(a ^ b for a, b in zip(intermediate, original_previous))

    def recover(self, token: str) -> AttackResult:
        body = split_token(token, CBC_PREFIX).body
        if len(body) < AES_BLOCK_BYTES * 2 or len(body) % AES_BLOCK_BYTES:
            raise AttackFailure("target is not a complete CBC token")

        self._queries = 0
        started = perf_counter()
        iv = body[:AES_BLOCK_BYTES]
        ciphertext = body[AES_BLOCK_BYTES:]
        blocks = [ciphertext[i : i + AES_BLOCK_BYTES] for i in range(0, len(ciphertext), AES_BLOCK_BYTES)]
        plaintext_blocks: list[bytes] = []
        previous = iv
        for block in blocks:
            plaintext_blocks.append(self._recover_block(block, previous))
            previous = block

        padded = b"".join(plaintext_blocks)
        plaintext = pkcs7_unpad(padded)
        return AttackResult(
            plaintext=plaintext,
            padded_plaintext=padded,
            queries=self._queries,
            elapsed_seconds=perf_counter() - started,
            blocks_recovered=len(blocks),
        )
