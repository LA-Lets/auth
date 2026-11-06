from datetime import datetime, timedelta, timezone
from uuid import UUID
from fastapi import HTTPException
from app.models.otp import EmailOTP
from app.models.users import User
from app.utils.otp import generate_otp, hash_otp, verify_otp_hash

OTP_TTL = timedelta(minutes=10)
RESEND_COOLDOWN = timedelta(seconds=60)
MAX_ATTEMPTS = 5


def send_otp_email(email: str, otp: str) -> None:
    raise RuntimeError("OTP email delivery is not configured")

def issue_email_otp(db, user_id, background_tasks):
    user = db.query(User).filter(User.user_id == UUID(str(user_id))).first()
    if not user:
        raise HTTPException(404, "User not found")
    now = datetime.now(timezone.utc)

    last = db.query(EmailOTP).filter(
        EmailOTP.user_id == user.id,
        EmailOTP.purpose == "verify_email",
    ).order_by(EmailOTP.created_at.desc()).first()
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

    background_tasks.add_task(send_otp_email, user.email, otp)


def verify_email_otp(db, email: str, otp: str):
    user = db.query(User).filter(User.email == email.lower()).first()
    if not user:
        raise HTTPException(400, "Invalid or expired code")
    if user.is_verified:
        return user

    rec = db.query(EmailOTP).filter(
        EmailOTP.user_id == user.id,
        EmailOTP.used.is_(False),
    ).order_by(EmailOTP.created_at.desc()).first()
    now = datetime.now(timezone.utc)
    if not rec or _as_utc(rec.expires_at) < now or rec.attempts >= MAX_ATTEMPTS:
        raise HTTPException(400, "Invalid or expired code")

    if not verify_otp_hash(otp, rec.otp_hash):
        rec.attempts += 1
        db.commit()
        raise HTTPException(400, "Invalid or expired code")

    rec.used = True
    user.is_verified = True
    db.commit()
    return user


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value