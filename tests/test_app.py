import pytest

from padding_oracle_lab.app import COOKIE_NAME, create_app
from padding_oracle_lab.tokens import b64url_encode, split_token


def _login(client):
    response = client.post("/login", json={"exp": 2_000_000_000, "role": "user", "uid": 1})
    assert response.status_code == 200
    return response.headers["Set-Cookie"].split(f"{COOKIE_NAME}=", 1)[1].split(";", 1)[0]


@pytest.mark.parametrize("mode", ["cbc-leaky", "cbc-unified", "etm", "gcm"])
def test_login_and_profile(mode):
    app = create_app(mode=mode)
    with app.test_client() as client:
        _login(client)
        response = client.get("/profile")
        assert response.status_code == 200
        assert response.get_json()["session"]["uid"] == 1


def test_leaky_mode_distinguishes_padding_error():
    app = create_app(mode="cbc-leaky")
    with app.test_client() as client:
        token = _login(client)
        parts = split_token(token, "v1.cbc.")
        body = bytearray(parts.body)
        body[-1] ^= 1
        client.set_cookie(COOKIE_NAME, "v1.cbc." + b64url_encode(bytes(body)))
        response = client.get("/profile")
        assert response.status_code == 403
        assert response.get_json()["error"] == "invalid_padding"


@pytest.mark.parametrize("mode", ["cbc-unified", "etm", "gcm"])
def test_non_leaky_modes_return_generic_error(mode):
    app = create_app(mode=mode)
    with app.test_client() as client:
        token = _login(client)
        prefix = token[: token.index(".", 3) + 1]
        parts = split_token(token, prefix)
        body = bytearray(parts.body)
        body[-1] ^= 1
        client.set_cookie(COOKIE_NAME, prefix + b64url_encode(bytes(body)))
        response = client.get("/profile")
        assert response.status_code == 401
        assert response.get_json() == {"error": "invalid_token"}
