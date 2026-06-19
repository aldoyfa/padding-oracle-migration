"""Flask demonstration app for local, authorized experiments only."""

from __future__ import annotations

import os
import time
from typing import Any

from flask import Flask, jsonify, make_response, request

from .tokens import (
    EtMCodec,
    ExpiredTokenError,
    GCMCodec,
    InvalidTokenError,
    PaddingError,
    PayloadError,
    TokenError,
    VulnerableCBCCodec,
    classify_token_error,
    deterministic_keys,
)


COOKIE_NAME = "session_token"


def create_app(*, mode: str = "cbc-leaky", encryption_key: bytes | None = None, mac_key: bytes | None = None) -> Flask:
    if mode not in {"cbc-leaky", "cbc-unified", "etm", "gcm"}:
        raise ValueError("mode must be cbc-leaky, cbc-unified, etm, or gcm")
    default_encryption, default_mac = deterministic_keys()
    encryption_key = default_encryption if encryption_key is None else encryption_key
    mac_key = default_mac if mac_key is None else mac_key

    codecs: dict[str, Any] = {
        "cbc-leaky": VulnerableCBCCodec(encryption_key),
        "cbc-unified": VulnerableCBCCodec(encryption_key),
        "etm": EtMCodec(encryption_key, mac_key),
        "gcm": GCMCodec(encryption_key),
    }
    codec = codecs[mode]
    app = Flask(__name__)
    app.config.update(TESTING=False, TOKEN_MODE=mode)

    @app.post("/login")
    def login():
        supplied = request.get_json(silent=True)
        payload = supplied if isinstance(supplied, dict) else {"role": "user", "uid": 1001}
        payload = dict(payload)
        payload.setdefault("exp", int(time.time()) + 3600)
        token = codec.encrypt(payload)
        response = make_response(jsonify({"mode": mode, "status": "issued"}))
        response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="Strict", secure=False)
        return response

    @app.get("/profile")
    def profile():
        token = request.cookies.get(COOKIE_NAME, "")
        try:
            payload = codec.decrypt(token)
        except TokenError as exc:
            if mode == "cbc-leaky":
                status_by_type = {
                    PaddingError: 403,
                    PayloadError: 422,
                    ExpiredTokenError: 401,
                    InvalidTokenError: 400,
                }
                status = next((code for kind, code in status_by_type.items() if isinstance(exc, kind)), 400)
                return jsonify({"error": classify_token_error(exc)}), status
            return jsonify({"error": "invalid_token"}), 401
        return jsonify({"session": payload, "status": "valid"})

    @app.get("/health")
    def health():
        return jsonify({"mode": mode, "status": "ok"})

    return app


def main() -> None:
    mode = os.environ.get("TOKEN_MODE", "cbc-leaky")
    create_app(mode=mode).run(host="127.0.0.1", port=5000, debug=False)


if __name__ == "__main__":
    main()
