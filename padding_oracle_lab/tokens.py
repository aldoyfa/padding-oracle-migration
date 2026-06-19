"""Token codecs used by the vulnerable and migrated session prototypes."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_BLOCK_BYTES = 16
CBC_PREFIX = "v1.cbc."
ETM_PREFIX = "v1.etm."
GCM_PREFIX = "v2.gcm."


class TokenError(ValueError):
    """Base class for token validation failures."""


class InvalidTokenError(TokenError):
    """The token envelope is malformed."""


class PaddingError(TokenError):
    """CBC plaintext has invalid PKCS#7 padding."""


class PayloadError(TokenError):
    """The authenticated/plaintext payload is not valid session JSON."""


class ExpiredTokenError(TokenError):
    """The session has expired."""


class AuthenticationError(TokenError):
    """The HMAC or AEAD authentication tag is invalid."""


def _validate_aes256_key(key: bytes, name: str = "key") -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes for AES-256")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise InvalidTokenError("missing Base64URL body")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise InvalidTokenError("Base64URL body must be ASCII") from exc
    if any(ch not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in raw):
        raise InvalidTokenError("invalid Base64URL alphabet")
    try:
        return base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidTokenError("invalid Base64URL encoding") from exc


def serialize_payload(payload: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PayloadError("payload is not JSON serializable") from exc


def parse_payload(data: bytes, now: int | None = None) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PayloadError("plaintext is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise PayloadError("session payload must be a JSON object")
    if "exp" in value:
        if not isinstance(value["exp"], int):
            raise PayloadError("exp must be an integer Unix timestamp")
        if value["exp"] <= (int(time.time()) if now is None else now):
            raise ExpiredTokenError("session expired")
    return value


def pkcs7_pad(data: bytes) -> bytes:
    padder = padding.PKCS7(AES_BLOCK_BYTES * 8).padder()
    return padder.update(data) + padder.finalize()


def pkcs7_unpad(data: bytes) -> bytes:
    try:
        unpadder = padding.PKCS7(AES_BLOCK_BYTES * 8).unpadder()
        return unpadder.update(data) + unpadder.finalize()
    except ValueError as exc:
        raise PaddingError("invalid PKCS#7 padding") from exc


def _cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def _cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


@dataclass(frozen=True)
class TokenParts:
    prefix: str
    body: bytes


def split_token(token: str, prefix: str) -> TokenParts:
    if not isinstance(token, str) or not token.startswith(prefix):
        raise InvalidTokenError(f"expected token prefix {prefix}")
    return TokenParts(prefix=prefix, body=b64url_decode(token[len(prefix) :]))


class VulnerableCBCCodec:
    """AES-CBC session codec intentionally lacking ciphertext authentication."""

    prefix = CBC_PREFIX

    def __init__(self, key: bytes):
        _validate_aes256_key(key)
        self._key = key

    def encrypt(self, payload: Mapping[str, Any], *, iv: bytes | None = None) -> str:
        iv = os.urandom(AES_BLOCK_BYTES) if iv is None else iv
        if len(iv) != AES_BLOCK_BYTES:
            raise ValueError("CBC IV must be 16 bytes")
        ciphertext = _cbc_encrypt(self._key, iv, pkcs7_pad(serialize_payload(payload)))
        return self.prefix + b64url_encode(iv + ciphertext)

    def decode_envelope(self, token: str) -> tuple[bytes, bytes]:
        body = split_token(token, self.prefix).body
        if len(body) < AES_BLOCK_BYTES * 2 or len(body) % AES_BLOCK_BYTES:
            raise InvalidTokenError("CBC token must contain an IV and complete ciphertext blocks")
        return body[:AES_BLOCK_BYTES], body[AES_BLOCK_BYTES:]

    def decrypt_bytes(self, token: str) -> bytes:
        iv, ciphertext = self.decode_envelope(token)
        return pkcs7_unpad(_cbc_decrypt(self._key, iv, ciphertext))

    def decrypt(self, token: str, *, now: int | None = None) -> dict[str, Any]:
        return parse_payload(self.decrypt_bytes(token), now=now)

    def has_valid_padding(self, token: str) -> bool:
        try:
            self.decrypt_bytes(token)
            return True
        except PaddingError:
            return False
        except InvalidTokenError:
            return False


class EtMCodec:
    """AES-CBC protected with HMAC-SHA256 in Encrypt-then-MAC order."""

    prefix = ETM_PREFIX
    _tag_bytes = hashlib.sha256().digest_size

    def __init__(self, encryption_key: bytes, mac_key: bytes):
        _validate_aes256_key(encryption_key, "encryption_key")
        if not isinstance(mac_key, bytes) or len(mac_key) < 32:
            raise ValueError("mac_key must contain at least 32 bytes")
        self._encryption_key = encryption_key
        self._mac_key = mac_key

    def _mac(self, encrypted: bytes) -> bytes:
        return hmac.new(self._mac_key, self.prefix.encode("ascii") + encrypted, hashlib.sha256).digest()

    def encrypt(self, payload: Mapping[str, Any], *, iv: bytes | None = None) -> str:
        iv = os.urandom(AES_BLOCK_BYTES) if iv is None else iv
        if len(iv) != AES_BLOCK_BYTES:
            raise ValueError("CBC IV must be 16 bytes")
        ciphertext = _cbc_encrypt(self._encryption_key, iv, pkcs7_pad(serialize_payload(payload)))
        encrypted = iv + ciphertext
        return self.prefix + b64url_encode(encrypted + self._mac(encrypted))

    def decrypt_bytes(self, token: str) -> bytes:
        body = split_token(token, self.prefix).body
        minimum = AES_BLOCK_BYTES * 2 + self._tag_bytes
        if len(body) < minimum or (len(body) - self._tag_bytes) % AES_BLOCK_BYTES:
            raise InvalidTokenError("invalid Encrypt-then-MAC token length")
        encrypted, supplied_tag = body[:-self._tag_bytes], body[-self._tag_bytes :]
        if not hmac.compare_digest(self._mac(encrypted), supplied_tag):
            raise AuthenticationError("invalid HMAC")
        iv, ciphertext = encrypted[:AES_BLOCK_BYTES], encrypted[AES_BLOCK_BYTES:]
        return pkcs7_unpad(_cbc_decrypt(self._encryption_key, iv, ciphertext))

    def decrypt(self, token: str, *, now: int | None = None) -> dict[str, Any]:
        return parse_payload(self.decrypt_bytes(token), now=now)


class GCMCodec:
    """AES-GCM session codec with the version bound as associated data."""

    prefix = GCM_PREFIX
    nonce_bytes = 12
    tag_bytes = 16

    def __init__(self, key: bytes):
        _validate_aes256_key(key)
        self._aead = AESGCM(key)
        self._aad = self.prefix.rstrip(".").encode("ascii")

    def encrypt(self, payload: Mapping[str, Any], *, nonce: bytes | None = None) -> str:
        nonce = os.urandom(self.nonce_bytes) if nonce is None else nonce
        if len(nonce) != self.nonce_bytes:
            raise ValueError("GCM nonce must be 12 bytes")
        ciphertext_and_tag = self._aead.encrypt(nonce, serialize_payload(payload), self._aad)
        return self.prefix + b64url_encode(nonce + ciphertext_and_tag)

    def decrypt_bytes(self, token: str) -> bytes:
        body = split_token(token, self.prefix).body
        if len(body) < self.nonce_bytes + self.tag_bytes + 1:
            raise InvalidTokenError("GCM token is too short")
        nonce = body[: self.nonce_bytes]
        try:
            return self._aead.decrypt(nonce, body[self.nonce_bytes :], self._aad)
        except InvalidTag as exc:
            raise AuthenticationError("invalid GCM authentication tag") from exc

    def decrypt(self, token: str, *, now: int | None = None) -> dict[str, Any]:
        return parse_payload(self.decrypt_bytes(token), now=now)


def classify_token_error(exc: TokenError) -> str:
    if isinstance(exc, PaddingError):
        return "invalid_padding"
    if isinstance(exc, AuthenticationError):
        return "authentication_failed"
    if isinstance(exc, PayloadError):
        return "invalid_payload"
    if isinstance(exc, ExpiredTokenError):
        return "expired"
    return "invalid_token"


def deterministic_keys() -> tuple[bytes, bytes]:
    """Return reproducible research-only keys; never use these in production."""
    return (
        bytes.fromhex("00112233445566778899aabbccddeeff" * 2),
        bytes.fromhex("ffeeddccbbaa99887766554433221100" * 2),
    )
