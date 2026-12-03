import asyncio
import http.client
import json
import os
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, HTTPException, status

from os_auth.utils.deps import get_current_user

_AUTHORIZATION_PATH = "/access-control/authorization/check"
_REQUEST_TIMEOUT_SECONDS = 5
_MAX_RESPONSE_BYTES = 1024


class ACMAuthorizationUnavailable(RuntimeError):
    pass


async def check_acm_permission(user_id: UUID, permission: str) -> bool:
    authorization_url = os.getenv("ACM_AUTHORIZATION_URL", "").strip()
    authorization_token = os.getenv("ACM_AUTHORIZATION_TOKEN", "")
    if not authorization_url or not authorization_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ACM authorization is not configured",
        )

    try:
        return await asyncio.to_thread(
            _request_acm_permission,
            authorization_url,
            authorization_token,
            user_id,
            permission,
        )
    except ACMAuthorizationUnavailable as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ACM authorization service is unavailable",
        ) from error


def _request_acm_permission(
    authorization_url: str,
    authorization_token: str,
    user_id: UUID,
    permission: str,
) -> bool:
    parsed_url = urlsplit(authorization_url)
    if (
        not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ACMAuthorizationUnavailable("Invalid ACM authorization URL.")

    try:
        port = parsed_url.port
    except ValueError as error:
        raise ACMAuthorizationUnavailable("Invalid ACM authorization URL.") from error

    if parsed_url.scheme == "https":
        connection = http.client.HTTPSConnection(
            parsed_url.hostname,
            port=port,
            timeout=_REQUEST_TIMEOUT_SECONDS,
        )
    elif (
        parsed_url.scheme == "http"
        and os.getenv("APP_ENV", "").strip().lower() != "production"
        and parsed_url.hostname in {"localhost", "127.0.0.1", "::1"}
    ):
        connection = http.client.HTTPConnection(
            parsed_url.hostname,
            port=port,
            timeout=_REQUEST_TIMEOUT_SECONDS,
        )
    else:
        raise ACMAuthorizationUnavailable(
            "ACM authorization URL must use HTTPS."
        )

    base_path = parsed_url.path.rstrip("/")
    endpoint = f"{base_path}{_AUTHORIZATION_PATH}"
    request_body = json.dumps(
        {"user_id": str(user_id), "permission": permission}
    ).encode("utf-8")
    try:
        connection.request(
            "POST",
            endpoint,
            body=request_body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-ACM-Authorization-Token": authorization_token,
            },
        )
        response = connection.getresponse()
        if response.status != status.HTTP_200_OK:
            raise ACMAuthorizationUnavailable(
                f"ACM authorization returned HTTP {response.status}."
            )
        response_body = response.read(_MAX_RESPONSE_BYTES + 1)
        if len(response_body) > _MAX_RESPONSE_BYTES:
            raise ACMAuthorizationUnavailable(
                "ACM authorization returned an oversized response."
            )
    except (OSError, http.client.HTTPException) as error:
        raise ACMAuthorizationUnavailable(
            "Could not reach the ACM authorization service."
        ) from error
    finally:
        connection.close()

    try:
        result = json.loads(response_body)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ACMAuthorizationUnavailable(
            "ACM authorization returned an invalid response."
        ) from error

    allowed = result.get("allowed") if isinstance(result, dict) else None
    if not isinstance(allowed, bool):
        raise ACMAuthorizationUnavailable(
            "ACM authorization returned an invalid response."
        )
    return allowed


def require_acm_permission(permission: str) -> Callable[..., Awaitable[dict]]:
    async def dependency(current_user: dict = Depends(get_current_user)) -> dict:
        if not await check_acm_permission(current_user["user_id"], permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden",
            )
        return current_user

    return dependency
