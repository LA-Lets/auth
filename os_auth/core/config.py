import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BASE_DIR / ".env")


APP_ENV = os.getenv("APP_ENV", "").strip().lower()
if APP_ENV not in {"development", "test", "production"}:
    raise RuntimeError("APP_ENV must be explicitly set to development, test, or production")
AUTH_DATABASE_URL = os.getenv("AUTH_DATABASE_URL")
if not AUTH_DATABASE_URL:
    print("AUTH_DATABASE_URL is not set, defaulting to sqlite:///auth.db for development/test")
    raise RuntimeError("AUTH_DATABASE_URL must be set to a PostgreSQL connection URL")

if APP_ENV == "production" and not AUTH_DATABASE_URL.startswith(
    ("postgres://", "postgresql://", "postgresql+")
):
    raise RuntimeError("Production requires a PostgreSQL AUTH_DATABASE_URL")

if AUTH_DATABASE_URL.startswith("postgres://"):
    AUTH_DATABASE_URL = AUTH_DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif AUTH_DATABASE_URL.startswith("postgresql://"):
    AUTH_DATABASE_URL = AUTH_DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

OTP_SECRET = os.getenv("OTP_SECRET")

JWT_PRIVATE_KEY = os.getenv("JWT_PRIVATE_KEY", "").replace("\\n", "\n")
JWT_PUBLIC_KEY = os.getenv("JWT_PUBLIC_KEY", "").replace("\\n", "\n")
JWT_ISSUER = os.getenv("JWT_ISSUER", "la-lets.auth")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "la-lets.platform")

if APP_ENV != "production" and not JWT_PRIVATE_KEY and not JWT_PUBLIC_KEY:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    _development_private_key = Ed25519PrivateKey.generate()
    JWT_PRIVATE_KEY = _development_private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    JWT_PUBLIC_KEY = (
        _development_private_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )

if APP_ENV == "production" and (not JWT_PRIVATE_KEY or not JWT_PUBLIC_KEY or not OTP_SECRET):
    raise RuntimeError("JWT_PRIVATE_KEY, JWT_PUBLIC_KEY and OTP_SECRET must be set in production")

OTP_SECRET = OTP_SECRET or secrets.token_urlsafe(32)
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "EdDSA")
if JWT_ALGORITHM != "EdDSA":
    raise RuntimeError("JWT_ALGORITHM must be EdDSA")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
DB_POOL_RECYCLE_SECONDS = int(os.getenv("DB_POOL_RECYCLE_SECONDS", "300"))
CROSS_SITE = os.getenv("CROSS_SITE", "false").lower() == "true"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"
# Browser origins allowed to call the API with credentials.
ALLOWED_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]
if not ALLOWED_ORIGINS and APP_ENV != "production":
    ALLOWED_ORIGINS = ["http://localhost:3000", "http://localhost:5173"]
AUTO_CREATE_TABLES = (
    os.getenv(
        "AUTO_CREATE_TABLES",
        "false" if APP_ENV == "production" else "true",
    ).lower()
    == "true"
)
