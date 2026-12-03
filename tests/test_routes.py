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

    monkeypatch.delenv("ACM_DATABASE_URL", raising=False)

    with pytest.raises(HTTPException) as error:
        await acm_utils.check_acm_permission(uuid4(), "auth.users.list")

    assert error.value.status_code == 503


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
