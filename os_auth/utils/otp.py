import hashlib
import hmac
import secrets

from os_auth.core.config import OTP_SECRET


def generate_otp(length: int = 6) -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(length))


def hash_otp(otp: str) -> str:
    # HMAC with a server secret, since 6-digit codes are brute-forceable if the DB leaks
    return hmac.new(OTP_SECRET.encode(), otp.encode(), hashlib.sha256).hexdigest()


def verify_otp_hash(otp: str, otp_hash: str) -> bool:
    return hmac.compare_digest(hash_otp(otp), otp_hash)
