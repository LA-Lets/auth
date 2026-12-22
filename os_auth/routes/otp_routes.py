import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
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
from os_auth.utils.rate_limit import (
    client_address,
    code_entry_limits,
    code_request_limits,
    enforce,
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


def _deliver_code(db, email: str, *, kind: str, issue) -> None:
    """Issue a code after the response is sent.

    The caller always gets the same reply at the same speed, so failures are only logged.
    """
    try:
        issue(db, email)
        logger.info("%s processed", kind)
    except HTTPException as error:
        logger.info("%s skipped status=%s", kind, error.status_code)
    except EmailDeliveryError:
        logger.error("%s failed reason=email_not_queued", kind)
    except Exception as error:
        # Database errors can quote the code's parameters, so only the type is recorded.
        logger.error("%s failed exception_class=%s", kind, type(error).__name__)
    finally:
        db.close()


def _issue_verification(db, email: str) -> None:
    user = get_user_by_email(db, email)
    if user and not user.is_verified:
        issue_email_otp(db, user.user_id)


def _issue_password_reset(db, email: str) -> None:
    user = get_user_by_email(db, email)
    if user and user.is_active:
        issue_password_reset_otp(db, user.user_id)


@router.post("/verify-email")
def verify_email(data: VerifyEmailIn, request: Request, db=Depends(get_db)):
    enforce(code_entry_limits("verify-email", str(data.email), client_address(request)))
    verify_email_otp(db, str(data.email), data.otp)
    return {"message": "Email verified"}


@router.post("/resend-otp")
def resend_otp(
    data: ResendIn, request: Request, background: BackgroundTasks, db=Depends(get_db)
):
    enforce(
        code_request_limits("resend-otp", str(data.email), client_address(request)),
        "Please wait before requesting another code",
    )
    background.add_task(
        _deliver_code, db, str(data.email), kind="resend-otp", issue=_issue_verification
    )
    return {"message": "If the account exists, a new code was sent."}


@router.post("/password-reset/request")
def request_password_reset(
    data: ResendIn, request: Request, background: BackgroundTasks, db=Depends(get_db)
):
    enforce(
        code_request_limits("password-reset", str(data.email), client_address(request)),
        "Please wait before requesting another code",
    )
    background.add_task(
        _deliver_code, db, str(data.email), kind="password-reset", issue=_issue_password_reset
    )
    return {"message": "If the account exists, a password reset code was sent."}


@router.post("/password-reset/confirm")
def confirm_password_reset(
    data: PasswordResetConfirmIn, request: Request, db=Depends(get_db)
):
    enforce(code_entry_limits("password-reset-entry", str(data.email), client_address(request)))
    reset_password_with_otp(db, str(data.email), data.otp, data.new_password)
    return {"message": "Password updated"}
