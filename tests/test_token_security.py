import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import jwt
import pytest

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("AUTH_DATABASE_URL", "sqlite:///:memory:")

from os_auth.core import token_security


USER_ID = "11111111-1111-4111-8111-111111111111"


def test_config_preserves_public_only_verifier_key():
    env = os.environ.copy()
    env.update(
        {
            "APP_ENV": "test",
            "AUTH_DATABASE_URL": "sqlite:///:memory:",
            "JWT_PRIVATE_KEY": "",
            "JWT_PUBLIC_KEY": "configured-verifier-public-key",
        }
    )
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from os_auth.core.config import JWT_PRIVATE_KEY, JWT_PUBLIC_KEY; "
                "print(repr(JWT_PRIVATE_KEY)); print(repr(JWT_PUBLIC_KEY))"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )

    assert result.stdout.splitlines() == ["''", "'configured-verifier-public-key'"]


def test_identity_only_token_contract():
    token = token_security.create_access_token(USER_ID)
    claims = token_security.decode_access_token(token)

    assert claims["sub"] == USER_ID
    assert claims["iss"] == token_security.JWT_ISSUER
    assert claims["aud"] == token_security.JWT_AUDIENCE
    assert {"iat", "exp", "jti"}.issubset(claims)
    assert "role" not in claims


def test_invalid_signature_is_rejected():
    token = token_security.create_access_token(USER_ID)
    tampered = token[:-1] + ("a" if token[-1] != "a" else "b")

    with pytest.raises(jwt.PyJWTError):
        token_security.decode_access_token(tampered)


def test_expired_issuer_and_audience_are_rejected():
    base = {
        "sub": USER_ID,
        "iss": token_security.JWT_ISSUER,
        "aud": token_security.JWT_AUDIENCE,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
        "jti": "expired-token",
    }
    expired = jwt.encode(base, token_security.JWT_PRIVATE_KEY, algorithm=token_security.JWT_ALGORITHM)
    with pytest.raises(jwt.ExpiredSignatureError):
        token_security.decode_access_token(expired)

    wrong_issuer = jwt.encode({**base, "exp": datetime.now(timezone.utc) + timedelta(minutes=5), "iss": "other"}, token_security.JWT_PRIVATE_KEY, algorithm=token_security.JWT_ALGORITHM)
    with pytest.raises(jwt.InvalidIssuerError):
        token_security.decode_access_token(wrong_issuer)

    wrong_audience = jwt.encode({**base, "exp": datetime.now(timezone.utc) + timedelta(minutes=5), "aud": "other"}, token_security.JWT_PRIVATE_KEY, algorithm=token_security.JWT_ALGORITHM)
    with pytest.raises(jwt.InvalidAudienceError):
        token_security.decode_access_token(wrong_audience)
