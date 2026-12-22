import logging

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from os_auth.core.database import get_db
from os_auth.services.auth_services import AuthError, auth_service
from os_auth.services.otp_services import EmailDeliveryError, issue_email_otp
from os_auth.shcema.auth_shcema import (
    LoginRequest,
    PasswordChangeRequest,
    RegisterIn,
    TokenOut,
    UserOut,
)
from os_auth.utils.acm import require_acm_permission
from os_auth.utils.cookies import (
    COOKIE_NAME,
    clear_refresh_cookie,
    set_refresh_cookie,
)
from os_auth.utils.deps import get_current_user
from os_auth.utils.origin import require_trusted_origin
from os_auth.utils.rate_limit import client_address, enforce, limiter, login_limits

router = APIRouter(prefix="/auth", tags=["Authentication"])
session_router = APIRouter(prefix="/auth", tags=["Authentication"])
logger = logging.getLogger("os_auth.login")


def _http_error(error: AuthError) -> HTTPException:
    return HTTPException(error.status_code, error.message)


@router.post("/register", status_code=201)
def register(
    data: RegisterIn,
    db=Depends(get_db),
    _current_user: dict = Depends(require_acm_permission("auth.users.register")),
):
    try:
        identity = auth_service.register_user(db, str(data.email), data.full_name, data.password)
        issue_email_otp(db, identity.user_id)
    except AuthError as error:
        raise _http_error(error) from error
    except EmailDeliveryError:
        raise HTTPException(503, "Verification email could not be delivered.") from None
    return {"message": "Account created. Check your email for the verification code."}


@router.post("/login", response_model=TokenOut)
def login_route(
    body: LoginRequest, request: Request, response: Response, db=Depends(get_db)
):
    limits = login_limits(str(body.email), client_address(request))
    enforce(limits, "Too many sign-in attempts. Try again later.")
    try:
        tokens = auth_service.authenticate_user(db, str(body.email), body.password)
    except AuthError as error:
        logger.warning(
            "login failed email=%s status=%s detail=%s",
            body.email,
            error.status_code,
            str(error),
        )
        raise _http_error(error) from error
    limiter.release(limits)
    limiter.forget(limits[0].key)
    set_refresh_cookie(response, tokens.refresh_token)
    return {"access_token": tokens.access_token, "token_type": "bearer"}


@session_router.post(
    "/refresh", response_model=TokenOut, dependencies=[Depends(require_trusted_origin)]
)
def refresh_route(
    response: Response,
    db=Depends(get_db),
    refresh_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
):
    if not refresh_token:
        raise HTTPException(401, "Refresh token is required")
    try:
        tokens = auth_service.refresh_session(db, refresh_token)
    except AuthError as error:
        raise _http_error(error) from error
    set_refresh_cookie(response, tokens.refresh_token)
    return {"access_token": tokens.access_token, "token_type": "bearer"}


@session_router.post(
    "/logout", status_code=204, dependencies=[Depends(require_trusted_origin)]
)
def logout_route(
    response: Response,
    db=Depends(get_db),
    refresh_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
):
    if refresh_token:
        auth_service.revoke_session(db, refresh_token)
    clear_refresh_cookie(response)


@router.post("/reset-password", status_code=204)
def change_password(
    payload: PasswordChangeRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    try:
        auth_service.change_password(
            db,
            current_user["user_id"],
            payload.current_password,
            payload.new_password,
        )
    except AuthError as error:
        raise _http_error(error) from error


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _current_user: dict = Depends(require_acm_permission("auth.users.list")),
):
    return auth_service.list_identities(db)
