from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.shcema.auth_shcema import LoginRequest, PasswordChangeRequest, RegisterIn, TokenOut
from app.services.auth_services import AuthError, auth_service
from app.services.otp_services import issue_email_otp
from app.utils.cookies import COOKIE_NAME, clear_refresh_cookie, set_refresh_cookie
from app.utils.deps import get_current_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _http_error(error: AuthError) -> HTTPException:
    return HTTPException(error.status_code, error.message)

@router.post("/register", status_code=201)
def register(data: RegisterIn, bg: BackgroundTasks, db=Depends(get_db)):
    try:
        identity = auth_service.register_user(db, str(data.email), data.full_name, data.password)
        issue_email_otp(db, identity.user_id, bg)
    except AuthError as error:
        raise _http_error(error)
    return {"message": "Account created. Check your email for the verification code."}


@router.post("/login", response_model=TokenOut)
def login_route(body: LoginRequest, response: Response, db=Depends(get_db)):
    try:
        tokens = auth_service.authenticate_user(db, str(body.email), body.password)
    except AuthError as error:
        raise _http_error(error)
    set_refresh_cookie(response, tokens.refresh_token)
    return {"access_token": tokens.access_token, "token_type": "bearer"}

@router.post("/refresh", response_model=TokenOut)
def refresh_route(response: Response, db=Depends(get_db),
                  refresh_token: str | None = Cookie(default=None, alias=COOKIE_NAME)):
    if not refresh_token:
        raise HTTPException(401, "Refresh token is required")
    try:
        tokens = auth_service.refresh_session(db, refresh_token)
    except AuthError as error:
        raise _http_error(error)
    set_refresh_cookie(response, tokens.refresh_token)
    return {"access_token": tokens.access_token, "token_type": "bearer"}

@router.post("/logout", status_code=204)
def logout_route(response: Response, db=Depends(get_db),
                 refresh_token: str | None = Cookie(default=None, alias=COOKIE_NAME)):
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
        raise _http_error(error)
