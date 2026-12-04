from datetime import UTC, datetime, timedelta
from uuid import UUID

import kathayati
from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from os_auth.models.otp import EmailOTP
from os_auth.models.users import User
from os_auth.utils.otp import generate_otp, hash_otp, verify_otp_hash

OTP_TTL = timedelta(minutes=10)
RESEND_COOLDOWN = timedelta(seconds=60)
MAX_ATTEMPTS = 5


class EmailDeliveryError(Exception):
    """Raised when an OTP notification cannot be queued."""


def send_otp_verifie_email(email: str, otp: str) -> None:
    try:
        kathayati.notify(
            template="auth-email-verification",
            channel="resend",
            recipient=email,
            data={"otp": otp},
            save_history=False,
        )
    except (kathayati.NotifyError, SQLAlchemyError, OSError, ValueError):
        raise EmailDeliveryError("OTP notification could not be queued.") from None


def issue_email_otp(db, user_id):
    user = db.query(User).filter(User.user_id == UUID(str(user_id))).first()
    if not user:
        raise HTTPException(404, "User not found")
    now = datetime.now(UTC)

    last = (
        db.query(EmailOTP)
        .filter(
            EmailOTP.user_id == user.id,
            EmailOTP.purpose == "verify_email",
        )
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    last_created_at = _as_utc(last.created_at) if last and last.created_at else None
    if last_created_at and now - last_created_at < RESEND_COOLDOWN:
        raise HTTPException(429, "Please wait before requesting another code")

    # invalidate older codes
    db.query(EmailOTP).filter(
        EmailOTP.user_id == user.id,
        EmailOTP.used.is_(False),
    ).update({"used": True})

    otp = generate_otp()
    db.add(EmailOTP(user_id=user.id, otp_hash=hash_otp(otp), expires_at=now + OTP_TTL))
    db.commit()

    send_otp_verifie_email(user.email, otp)


def verify_email_otp(db, email: str, otp: str):
    user = db.query(User).filter(User.email == email.lower()).first()
    if not user:
        raise HTTPException(400, "Invalid or expired code")
    if user.is_verified:
        return user

    rec = (
        db.query(EmailOTP)
        .filter(
            EmailOTP.user_id == user.id,
            EmailOTP.used.is_(False),
        )
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    now = datetime.now(UTC)
    if not rec or _as_utc(rec.expires_at) < now or rec.attempts >= MAX_ATTEMPTS:
        raise HTTPException(400, "Invalid or expired code")

    if not verify_otp_hash(otp, rec.otp_hash):
        rec.attempts += 1
        db.commit()
        raise HTTPException(400, "Invalid or expired code")

    rec.used = True
    user.is_verified = True
    user.verification_provenance = "email_otp"
    user.verification_reason = "email_otp_verification"
    user.verified_by = "email_otp"
    user.verified_at = datetime.now(UTC)
    db.commit()
    return user


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value
