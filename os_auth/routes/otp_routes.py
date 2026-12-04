from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field

from os_auth.core.database import get_db
from os_auth.services.auth_services import get_user_by_email
from os_auth.services.otp_services import (
    EmailDeliveryError,
    issue_email_otp,
    verify_email_otp,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


class VerifyEmailIn(BaseModel):
    email: EmailStr
    otp: str = Field(min_length=6, max_length=6)


class ResendIn(BaseModel):
    email: EmailStr


@router.post("/verify-email")
async def verify_email(data: VerifyEmailIn, db=Depends(get_db)):
    verify_email_otp(db, str(data.email), data.otp)
    return {"message": "Email verified"}


@router.post("/resend-otp")
def resend_otp(data: ResendIn, db=Depends(get_db)):
    user = get_user_by_email(db, str(data.email))
    if user and not user.is_verified:
        try:
            issue_email_otp(db, user.user_id)
        except EmailDeliveryError:
            raise HTTPException(
                503,
                "Verification email could not be delivered.",
            ) from None
    return {"message": "If the account exists, a new code was sent."}
