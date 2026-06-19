import pytest

from padding_oracle_lab.attack import AttackFailure, PaddingOracleAttacker
from padding_oracle_lab.tokens import VulnerableCBCCodec, deterministic_keys, serialize_payload


ENC_KEY, _ = deterministic_keys()


@pytest.mark.parametrize(
    "payload",
    [
        {"f": "", "r": "user", "u": 1},
        {"f": "x" * 40, "r": "user", "u": 1001},
        {"f": "x" * 96, "permissions": ["read", "write"], "u": 1001},
    ],
)
def test_attack_recovers_exact_plaintext(payload):
    codec = VulnerableCBCCodec(ENC_KEY)
    token = codec.encrypt(payload, iv=bytes(range(16)))
    result = PaddingOracleAttacker(codec.has_valid_padding).recover(token)
    assert result.plaintext == serialize_payload(payload)
    assert 1 <= result.queries <= result.blocks_recovered * 16 * 257


def test_attack_fails_without_a_signal():
    codec = VulnerableCBCCodec(ENC_KEY)
    token = codec.encrypt({"f": "x" * 20, "u": 1})
    with pytest.raises(AttackFailure):
        PaddingOracleAttacker(lambda _: False).recover(token)

