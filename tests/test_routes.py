import os

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("AUTH_DATABASE_URL", "sqlite:///:memory:")

from fastapi.routing import APIRoute

from os_auth.main import app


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
