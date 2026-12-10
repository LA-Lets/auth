import json
import os
from uuid import uuid4

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("AUTH_DATABASE_URL", "sqlite:///:memory:")

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from fastapi.routing import APIRoute

from os_auth.main import app
from os_auth.core.database import get_db
from os_auth.routes import auth_router
from os_auth.utils import acm as acm_utils
from os_auth.utils.deps import get_current_user


def test_auth_app_keeps_auth_verification_and_session_routes_once():
    mounted_routes = [
        route
        for mounted in app.routes
        for route in getattr(
            getattr(mounted, "original_router", None),
            "routes",
            [mounted],
        )
    ]
    route_pairs = [
        (route.path, method)
        for route in mounted_routes
        if isinstance(route, APIRoute)
        for method in route.methods
    ]

    expected_routes = {
        ("/auth/register", "POST"),
        ("/auth/login", "POST"),
        ("/auth/verify-email", "POST"),
        ("/auth/resend-otp", "POST"),
        ("/auth/refresh", "POST"),
        ("/auth/logout", "POST"),
        ("/auth/reset-password", "POST"),
        ("/auth/users", "GET"),
    }
    for route in expected_routes:
        assert route_pairs.count(route) == 1


@pytest.mark.parametrize(
    ("method", "path", "permission", "payload"),
    [
        (
            "post",
            "/auth/register",
            "auth.users.register",
            {
                "email": "new-user@example.com",
                "full_name": "New User",
                "password": "valid-password",
            },
        ),
        ("get", "/auth/users", "auth.users.list", None),
    ],
)
def test_acm_denies_auth_routes_without_permission(
    monkeypatch, method, path, permission, payload
):
    test_app = FastAPI()
    test_app.include_router(auth_router.router)
    test_app.dependency_overrides[get_current_user] = lambda: {"user_id": uuid4()}
    test_app.dependency_overrides[get_db] = lambda: None
    checked_permissions = []

    async def deny_permission(user_id, requested_permission):
        checked_permissions.append(requested_permission)
        return False

    monkeypatch.setattr(acm_utils, "check_acm_permission", deny_permission)
    client = TestClient(test_app)
    response = getattr(client, method)(path, json=payload) if payload else getattr(client, method)(path)

    assert response.status_code == 403
    assert checked_permissions == [permission]


@pytest.mark.asyncio
async def test_acm_unavailable_fails_closed(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.delenv("ACM_AUTHORIZATION_URL", raising=False)
    monkeypatch.delenv("ACM_AUTHORIZATION_TOKEN", raising=False)

    with pytest.raises(HTTPException) as error:
        await acm_utils.check_acm_permission(uuid4(), "auth.users.list")

    assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_acm_permission_uses_configured_http_service(monkeypatch):
    monkeypatch.setenv("ACM_AUTHORIZATION_URL", "https://acm.example.com")
    monkeypatch.setenv("ACM_AUTHORIZATION_TOKEN", "test-service-token")
    user_id = uuid4()
    requests = []

    def allow_request(url, token, requested_user_id, permission):
        requests.append((url, token, requested_user_id, permission))
        return True

    monkeypatch.setattr(acm_utils, "_request_acm_permission", allow_request)

    allowed = await acm_utils.check_acm_permission(user_id, "auth.users.list")

    assert allowed is True
    assert requests == [
        ("https://acm.example.com", "test-service-token", user_id, "auth.users.list")
    ]


def test_acm_http_request_uses_internal_service_contract(monkeypatch):
    user_id = uuid4()
    request_data = {}

    class FakeResponse:
        status = 200

        def read(self, limit):
            return b'{"allowed":true}'

    class FakeConnection:
        def __init__(self, host, port, timeout):
            request_data["connection"] = (host, port, timeout)

        def request(self, method, path, *, body, headers):
            request_data["request"] = (method, path, body, headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(acm_utils.http.client, "HTTPSConnection", FakeConnection)

    allowed = acm_utils._request_acm_permission(
        "https://acm.example.com",
        "test-service-token",
        user_id,
        "auth.users.list",
    )

    assert allowed is True
    assert request_data["connection"] == ("acm.example.com", None, 5)
    method, path, body, headers = request_data["request"]
    assert method == "POST"
    assert path == "/access-control/authorization/check"
    assert json.loads(body) == {
        "user_id": str(user_id),
        "permission": "auth.users.list",
    }
    assert headers["X-ACM-Authorization-Token"] == "test-service-token"


def test_acm_grant_allows_user_listing(monkeypatch):
    test_app = FastAPI()
    test_app.include_router(auth_router.router)
    test_app.dependency_overrides[get_current_user] = lambda: {"user_id": uuid4()}
    test_app.dependency_overrides[get_db] = lambda: None

    async def allow_permission(*args):
        return True

    monkeypatch.setattr(acm_utils, "check_acm_permission", allow_permission)
    monkeypatch.setattr(auth_router.auth_service, "list_identities", lambda db: [])

    response = TestClient(test_app).get("/auth/users")

    assert response.status_code == 200
    assert response.json() == []


def test_password_reset_via_otp(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from os_auth.core.database import Base
    from os_auth.models.users import User
    from os_auth.routes import otp_routes
    from os_auth.services import otp_services
    from os_auth.services.auth_services import AuthError, AuthService

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    sent = []
    monkeypatch.setattr(
        otp_services,
        "_send_otp_email",
        lambda email, otp, *, template: sent.append((email, otp, template)),
    )

    with SessionLocal() as db:
        identity = AuthService().register_user(db, "reset@example.com", "resetuser", "OldPassword123")
        user = db.query(User).filter(User.user_id == identity.user_id).one()
        user.is_verified = True
        db.commit()
        tokens = AuthService().authenticate_user(db, "reset@example.com", "OldPassword123")

    test_app = FastAPI()
    test_app.include_router(otp_routes.router)

    def override_db():
        with SessionLocal() as db:
            yield db

    test_app.dependency_overrides[get_db] = override_db
    client = TestClient(test_app)

    # Request reset OTP
    req_resp = client.post("/auth/password-reset/request", json={"email": "reset@example.com"})
    assert req_resp.status_code == 200
    assert len(sent) == 1
    assert sent[0][0] == "reset@example.com"
    assert sent[0][2] == "auth-password-reset"
    otp = sent[0][1]

    # Wrong OTP fails
    bad_resp = client.post(
        "/auth/password-reset/confirm",
        json={"email": "reset@example.com", "otp": "000000", "new_password": "NewPassword123"},
    )
    assert bad_resp.status_code == 400

    # Valid OTP resets password and revokes old refresh token
    ok_resp = client.post(
        "/auth/password-reset/confirm",
        json={"email": "reset@example.com", "otp": otp, "new_password": "NewPassword123"},
    )
    assert ok_resp.status_code == 200

    with SessionLocal() as db:
        # Old password fails, new password succeeds, old refresh token revoked
        try:
            AuthService().authenticate_user(db, "reset@example.com", "OldPassword123")
            raise AssertionError("Expected old password to fail")
        except AuthError:
            pass
        new_tokens = AuthService().authenticate_user(db, "reset@example.com", "NewPassword123")
        assert new_tokens.access_token
        try:
            AuthService().refresh_session(db, tokens.refresh_token)
            raise AssertionError("Expected old refresh token to be revoked")
        except AuthError:
            pass

    engine.dispose()
