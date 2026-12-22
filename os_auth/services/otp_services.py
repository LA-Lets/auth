from datetime import UTC, datetime, timedelta
from uuid import UUID

import kathayati
from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from os_auth.core.password_security import hash_password
from os_auth.models.otp import EmailOTP
from os_auth.models.users import User
from os_auth.services.auth_services import _revoke_all_sessions, lock_user
from os_auth.utils.otp import generate_otp, hash_otp, verify_otp_hash

OTP_TTL = timedelta(minutes=10)
RESEND_COOLDOWN = timedelta(seconds=60)
MAX_ATTEMPTS = 5


class EmailDeliveryError(Exception):
    """Raised when an OTP notification cannot be queued."""


def _send_otp_email(email: str, otp: str, *, template: str) -> None:
    try:
        kathayati.notify(
            template=template,
            channel="resend",
            recipient=email,
            data={"otp": otp},
            save_history=False,
        )
    except (kathayati.NotifyError, SQLAlchemyError, OSError, ValueError):
        raise EmailDeliveryError("OTP notification could not be queued.") from None


def send_otp_verifie_email(email: str, otp: str) -> None:
    _send_otp_email(email, otp, template="auth-email-verification")


def _issue_otp(db, user_id, *, purpose: str, sender) -> None:
    user = db.query(User).filter(User.user_id == UUID(str(user_id))).first()
    if not user:
        raise HTTPException(404, "User not found")
    # Serializes requests for this account so only one of them can pass the cooldown.
    user = lock_user(db, user.id)
    if not user:
        raise HTTPException(404, "User not found")
    now = datetime.now(UTC)

    last = (
        db.query(EmailOTP)
        .filter(
            EmailOTP.user_id == user.id,
            EmailOTP.purpose == purpose,
        )
        .order_by(EmailOTP.created_at.desc())
        .first()
    )
    last_created_at = _as_utc(last.created_at) if last and last.created_at else None
    if last_created_at and now - last_created_at < RESEND_COOLDOWN:
        db.rollback()
        raise HTTPException(429, "Please wait before requesting another code")

    # invalidate older codes for this purpose
    db.query(EmailOTP).filter(
        EmailOTP.user_id == user.id,
        EmailOTP.purpose == purpose,
        EmailOTP.used.is_(False),
    ).update({"used": True})

    otp = generate_otp()
    db.add(
        EmailOTP(
            user_id=user.id,
            otp_hash=hash_otp(otp),
            purpose=purpose,
            expires_at=now + OTP_TTL,
        )
    )
    email = user.email
    db.commit()

    sender(email, otp)


def _consume_otp(db, email: str, otp: str, *, purpose: str) -> User:
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    # The lock makes reading, counting, and using an attempt one step, and is held until
    # the caller commits the change that the code authorizes.
    user = lock_user(db, user.id) if user else None
    if not user:
        raise HTTPException(400, "Invalid or expired code")

    rec = (
        db.query(EmailOTP)
        .filter(
            EmailOTP.user_id == user.id,
            EmailOTP.purpose == purpose,
            EmailOTP.used.is_(False),
        )
        .order_by(EmailOTP.created_at.desc())
        .populate_existing()
        .first()
    )
    now = datetime.now(UTC)
    if not rec or _as_utc(rec.expires_at) < now or rec.attempts >= MAX_ATTEMPTS:
        db.rollback()
        raise HTTPException(400, "Invalid or expired code")

    if not verify_otp_hash(otp, rec.otp_hash):
        rec.attempts += 1
        db.commit()
        raise HTTPException(400, "Invalid or expired code")

    rec.used = True
    return user


def issue_email_otp(db, user_id):
    _issue_otp(db, user_id, purpose="verify_email", sender=send_otp_verifie_email)


def verify_email_otp(db, email: str, otp: str):
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user or user.is_verified:
        # Replying "already verified" would tell a stranger that the account exists.
        raise HTTPException(400, "Invalid or expired code")

    user = _consume_otp(db, email, otp, purpose="verify_email")
    user.is_verified = True
    user.verification_provenance = "email_otp"
    user.verification_reason = "email_otp_verification"
    user.verified_by = "email_otp"
    user.verified_at = datetime.now(UTC)
    db.commit()
    return user


def issue_password_reset_otp(db, user_id) -> None:
    _issue_otp(
        db,
        user_id,
        purpose="reset_password",
        sender=lambda email, otp: _send_otp_email(email, otp, template="auth-password-reset"),
    )


def reset_password_with_otp(db, email: str, otp: str, new_password: str) -> User:
    user = db.query(User).filter(User.email == email.strip().lower()).first()
    if not user or not user.is_active:
        raise HTTPException(400, "Invalid or expired code")

    user = _consume_otp(db, email, otp, purpose="reset_password")
    if not user.is_active:
        db.rollback()
        raise HTTPException(400, "Invalid or expired code")
    user.hashed_password = hash_password(new_password)
    _revoke_all_sessions(db, user.id)
    db.commit()
    return user


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value
