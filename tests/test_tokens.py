import json
import time

import pytest

from padding_oracle_lab.tokens import (
    AuthenticationError,
    EtMCodec,
    ExpiredTokenError,
    GCMCodec,
    InvalidTokenError,
    PaddingError,
    PayloadError,
    VulnerableCBCCodec,
    b64url_decode,
    b64url_encode,
    deterministic_keys,
    split_token,
)


ENC_KEY, MAC_KEY = deterministic_keys()
PAYLOAD = {"exp": 2_000_000_000, "role": "user", "uid": 1001}


@pytest.mark.parametrize(
    "codec",
    [VulnerableCBCCodec(ENC_KEY), EtMCodec(ENC_KEY, MAC_KEY), GCMCodec(ENC_KEY)],
)
def test_round_trip(codec):
    token = codec.encrypt(PAYLOAD)
    assert codec.decrypt(token, now=1_900_000_000) == PAYLOAD


def test_deterministic_cbc_known_answer():
    codec = VulnerableCBCCodec(ENC_KEY)
    token = codec.encrypt({"r": "user", "u": 1}, iv=bytes(16))
    assert token == "v1.cbc.AAAAAAAAAAAAAAAAAAAAAIb3rinoEjhT9TTY09pG2NB5S_lrEtVj9fvyWMHQrjwh"
    assert codec.decrypt(token) == {"r": "user", "u": 1}


@pytest.mark.parametrize("value", ["", "%%%", "å", "a="])
def test_malformed_base64url_is_rejected(value):
    with pytest.raises(InvalidTokenError):
        b64url_decode(value)


def test_cbc_invalid_length_is_rejected():
    codec = VulnerableCBCCodec(ENC_KEY)
    with pytest.raises(InvalidTokenError):
        codec.decrypt("v1.cbc." + b64url_encode(b"short"))


def test_cbc_exposes_padding_error():
    codec = VulnerableCBCCodec(ENC_KEY)
    token = codec.encrypt(PAYLOAD, iv=bytes(16))
    body = bytearray(split_token(token, codec.prefix).body)
    body[-1] ^= 1
    with pytest.raises(PaddingError):
        codec.decrypt(codec.prefix + b64url_encode(bytes(body)))


def test_valid_padding_with_invalid_json_is_distinguishable():
    codec = VulnerableCBCCodec(ENC_KEY)
    token = codec.encrypt({"x": 1}, iv=bytes(16))
    body = bytearray(split_token(token, codec.prefix).body)
    body[0] ^= ord("{") ^ ord("[")
    modified = codec.prefix + b64url_encode(bytes(body))
    assert codec.has_valid_padding(modified)
    with pytest.raises(PayloadError):
        codec.decrypt(modified)


@pytest.mark.parametrize("codec", [EtMCodec(ENC_KEY, MAC_KEY), GCMCodec(ENC_KEY)])
def test_authenticated_token_rejects_single_bit_mutation(codec):
    token = codec.encrypt(PAYLOAD)
    parts = split_token(token, codec.prefix)
    mutated = bytearray(parts.body)
    mutated[len(mutated) // 2] ^= 1
    with pytest.raises(AuthenticationError):
        codec.decrypt(codec.prefix + b64url_encode(bytes(mutated)))


def test_expired_token_is_rejected():
    codec = GCMCodec(ENC_KEY)
    token = codec.encrypt({"exp": 100, "uid": 1})
    with pytest.raises(ExpiredTokenError):
        codec.decrypt(token, now=101)


def test_gcm_nonces_are_unique_for_repeated_encryption():
    codec = GCMCodec(ENC_KEY)
    nonces = {split_token(codec.encrypt(PAYLOAD), codec.prefix).body[:12] for _ in range(500)}
    assert len(nonces) == 500
