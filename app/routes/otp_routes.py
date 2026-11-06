from fastapi import APIRouter, BackgroundTasks, Depends
from pydantic import BaseModel, EmailStr, Field

from app.core.database import get_db
from app.services.auth_services import get_user_by_email
from app.services.otp_services import issue_email_otp, verify_email_otp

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
async def resend_otp(data: ResendIn, bg: BackgroundTasks, db=Depends(get_db)):
    user = get_user_by_email(db, str(data.email))
    if user and not user.is_verified:
        issue_email_otp(db, user.user_id, bg)
    return {"message": "If the account exists, a new code was sent."}