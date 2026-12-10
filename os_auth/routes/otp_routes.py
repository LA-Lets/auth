import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field

from os_auth.core.database import get_db
from os_auth.services.auth_services import get_user_by_email
from os_auth.services.otp_services import (
    EmailDeliveryError,
    issue_email_otp,
    issue_password_reset_otp,
    reset_password_with_otp,
    verify_email_otp,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
logger = logging.getLogger("os_auth.otp")


class VerifyEmailIn(BaseModel):
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6)


class ResendIn(BaseModel):
    email: EmailStr


class PasswordResetConfirmIn(BaseModel):
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6)
    new_password: str = Field(min_length=8, max_length=128)


@router.post("/verify-email")
async def verify_email(data: VerifyEmailIn, db=Depends(get_db)):
    verify_email_otp(db, str(data.email), data.otp)
    return {"message": "Email verified"}


@router.post("/resend-otp")
def resend_otp(data: ResendIn, db=Depends(get_db)):
    user = get_user_by_email(db, str(data.email))
    if not user:
        logger.warning("resend-otp skipped email=%s reason=user_not_found", data.email)
    elif user.is_verified:
        logger.info("resend-otp skipped email=%s reason=already_verified", data.email)
    else:
        try:
            issue_email_otp(db, user.user_id)
            logger.info("resend-otp queued email=%s", data.email)
        except EmailDeliveryError:
            raise HTTPException(
                503,
                "Verification email could not be delivered.",
            ) from None
    return {"message": "If the account exists, a new code was sent."}


@router.post("/password-reset/request")
def request_password_reset(data: ResendIn, db=Depends(get_db)):
    user = get_user_by_email(db, str(data.email))
    if not user:
        logger.warning("password-reset skipped email=%s reason=user_not_found", data.email)
    elif not user.is_active:
        logger.warning("password-reset skipped email=%s reason=account_disabled", data.email)
    else:
        try:
            issue_password_reset_otp(db, user.user_id)
            logger.info("password-reset queued email=%s", data.email)
        except EmailDeliveryError:
            raise HTTPException(
                503,
                "Password reset email could not be delivered.",
            ) from None
    return {"message": "If the account exists, a password reset code was sent."}


@router.post("/password-reset/confirm")
def confirm_password_reset(data: PasswordResetConfirmIn, db=Depends(get_db)):
    reset_password_with_otp(db, str(data.email), data.otp, data.new_password)
    return {"message": "Password updated"}
