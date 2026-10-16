from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.password_security import hash_password, verify_password
from app.models.users import User
from app.shcema.auth_shcema import LoginRequest, PasswordChangeRequest, RegisterIn, TokenOut
from app.services.auth_services import (
    auth_service,
    create_user,
)
from app.services.otp_services import issue_email_otp
from app.utils.cookies import COOKIE_NAME, clear_refresh_cookie, set_refresh_cookie
from app.utils.deps import get_current_user

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", status_code=201)
def register(data: RegisterIn, bg: BackgroundTasks, db=Depends(get_db)):
    user = create_user(db, data)
    issue_email_otp(db, user, bg)
    return {"message": "Account created. Check your email for the verification code."}


@router.post("/login", response_model=TokenOut)
def login_route(body: LoginRequest, response: Response, db=Depends(get_db)):
    access, refresh = auth_service.login(db, body.email, body.password)
    set_refresh_cookie(response, refresh)
    return {"access_token": access, "token_type": "bearer"}

@router.post("/refresh", response_model=TokenOut)
def refresh_route(response: Response, db=Depends(get_db),
                  refresh_token: str | None = Cookie(default=None, alias=COOKIE_NAME)):
    if not refresh_token:
        raise HTTPException(401, "Refresh token is required")
    access, new_refresh = auth_service.refresh(db, refresh_token)
    set_refresh_cookie(response, new_refresh)
    return {"access_token": access, "token_type": "bearer"}

@router.post("/logout", status_code=204)
def logout_route(response: Response, db=Depends(get_db),
                 refresh_token: str | None = Cookie(default=None, alias=COOKIE_NAME)):
    if refresh_token:
        auth_service.logout(db, refresh_token)
    clear_refresh_cookie(response)


@router.post("/reset-password", status_code=204)
def change_password(
    payload: PasswordChangeRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    user = db.get(User, int(current_user["id"]))
    if not user:
        raise HTTPException(404, "User not found")
    if not verify_password(payload.current_password, user.hashed_password):
        raise HTTPException(401, "Old password is incorrect")
    user.hashed_password = hash_password(payload.new_password)
    db.commit()
