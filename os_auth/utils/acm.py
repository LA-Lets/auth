import os
from collections.abc import Awaitable, Callable
from uuid import UUID

from fastapi import Depends, HTTPException, status

from os_auth.utils.deps import get_current_user


async def check_acm_permission(user_id: UUID, permission: str) -> bool:
    if not os.getenv("ACM_DATABASE_URL", "").strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ACM authorization is not configured",
        )

    try:
        from os_acm.core.database import SessionFactory
        from os_acm.services.access import check_permissions
    except ImportError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ACM authorization is unavailable",
        ) from error

    async with SessionFactory() as session:
        return await check_permissions(session, user_id, [permission], "ALL")


def require_acm_permission(permission: str) -> Callable[..., Awaitable[dict]]:
    async def dependency(current_user: dict = Depends(get_current_user)) -> dict:
        if not await check_acm_permission(current_user["user_id"], permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden",
            )
        return current_user

    return dependency
