from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from app.core.password_security import hash_password, password_needs_rehash, verify_password
from app.core.token_security import (
    REFRESH_TOKEN_EXPIRE_DAYS,
    create_access_token,
    decode_access_token,
    hash_refresh_token,
    new_refresh_token,
)
from app.models.refresh_token import RefreshToken
from app.models.users import User


class AuthError(Exception):
    status_code = 400

    def __init__(self, message: str = "Authentication request failed"):
        self.message = message
        super().__init__(message)


class InvalidCredentials(AuthError):
    status_code = 401

    def __init__(self):
        super().__init__("Invalid email or password")


class AccountDisabled(AuthError):
    status_code = 403

    def __init__(self):
        super().__init__("Account disabled")


class EmailNotVerified(AuthError):
    status_code = 403

    def __init__(self):
        super().__init__("Email not verified")


class SessionInvalid(AuthError):
    status_code = 401

    def __init__(self):
        super().__init__("Session invalid")


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str


@dataclass(frozen=True)
class Identity:
    user_id: UUID
    username: str
    email: str
    is_active: bool
    is_verified: bool


class AuthService:
    """Application-level identity API; HTTP adapters should call this class."""

    def register_user(self, db, email: str, username: str, password: str) -> Identity:
        normalized_email = email.lower()
        if get_user_by_email(db, normalized_email):
            raise AuthError("An account with this email already exists")
        user = User(
            username=username,
            email=normalized_email,
            hashed_password=hash_password(password),
            is_verified=False,
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return _identity(user)

    def authenticate_user(self, db, email: str, password: str) -> TokenPair:
        user = verify_credentials(db, email, password)
        return _issue_tokens(db, user, family_id=str(uuid4()))

    def verify_access_token(self, token: str) -> dict[str, Any]:
        return decode_access_token(token)

    def refresh_session(self, db, raw_token: str) -> TokenPair:
        return _refresh(db, raw_token)

    def revoke_session(self, db, raw_token: str) -> None:
        _revoke_session(db, raw_token)

    def revoke_all_sessions(self, db, user_id: UUID | str) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        _revoke_all_sessions(db, user.id)
        db.commit()

    def get_identity(self, db, user_id: UUID | str) -> Identity | None:
        user = _get_user_by_public_id(db, user_id)
        return _identity(user) if user else None

    def change_password(self, db, user_id: UUID | str, current_password: str, new_password: str) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        if not verify_password(current_password, user.hashed_password):
            raise InvalidCredentials()
        user.hashed_password = hash_password(new_password)
        _revoke_all_sessions(db, user.id)
        db.commit()

    def deactivate_user(self, db, user_id: UUID | str) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        user.is_active = False
        _revoke_all_sessions(db, user.id)
        db.commit()

    def delete_user(self, db, user_id: UUID | str) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        db.query(RefreshToken).filter(RefreshToken.user_id == user.id).delete(
            synchronize_session=False,
        )
        db.delete(user)
        db.commit()

auth_service = AuthService()


def get_user_by_email(db, email):
    return db.query(User).filter(User.email == email.lower()).first()


def verify_credentials(db, email: str, password: str) -> User:
    user = get_user_by_email(db, email)
    if not user:
        # Keep timing comparable for unknown accounts without exposing account state.
        verify_password(password, hash_password("unusable-auth-dummy-password"))
        raise InvalidCredentials()
    if not verify_password(password, user.hashed_password):
        raise InvalidCredentials()
    if not user.is_active:
        raise AccountDisabled()
    if not user.is_verified:
        raise EmailNotVerified()
    if password_needs_rehash(user.hashed_password):
        user.hashed_password = hash_password(password)
        db.commit()
    return user


def _issue_tokens(db, user: User, family_id: str) -> TokenPair:
    raw, hashed = new_refresh_token()
    session = RefreshToken(
        user_id=user.id,
        family_id=family_id,
        token_hash=hashed,
        expires_at=now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(session)
    db.commit()
    return TokenPair(create_access_token(user.user_id), raw)


def _refresh(db, raw_token: str) -> TokenPair:
    row = db.query(RefreshToken).filter_by(
        token_hash=hash_refresh_token(raw_token)
    ).with_for_update().first()
    if not row:
        raise SessionInvalid()
    if row.revoked_at:
        _revoke_family(db, row.family_id)
        raise SessionInvalid()
    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now():
        row.revoked_at = now()
        db.commit()
        raise SessionInvalid()
    user = db.get(User, row.user_id)
    if not user or not user.is_active:
        row.revoked_at = now()
        db.commit()
        raise AccountDisabled()

    # Both revocation and replacement are committed together, preserving rotation atomicity.
    row.revoked_at = now()
    replacement_raw, replacement_hash = new_refresh_token()
    replacement = RefreshToken(
        user_id=user.id,
        family_id=row.family_id,
        token_hash=replacement_hash,
        expires_at=now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(replacement)
    db.flush()
    row.replaced_by = replacement.id
    db.commit()
    return TokenPair(create_access_token(user.user_id), replacement_raw)


def _revoke_session(db, raw_token: str) -> None:
    row = db.query(RefreshToken).filter_by(token_hash=hash_refresh_token(raw_token)).first()
    if row and row.revoked_at is None:
        row.revoked_at = now()
        db.commit()


def _revoke_family(db, family_id: str) -> None:
    db.query(RefreshToken).filter(
        RefreshToken.family_id == family_id,
        RefreshToken.revoked_at.is_(None),
    ).update({"revoked_at": now()}, synchronize_session=False)
    db.commit()


def _revoke_all_sessions(db, user_id: int) -> None:
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user_id,
        RefreshToken.revoked_at.is_(None),
    ).update({"revoked_at": now()}, synchronize_session=False)


def _get_user_by_public_id(db, user_id: UUID | str) -> User | None:
    return db.query(User).filter(User.user_id == UUID(str(user_id))).first()


def _identity(user: User) -> Identity:
    return Identity(user.user_id, user.username, user.email, user.is_active, user.is_verified)


def now() -> datetime:
    return datetime.now(timezone.utc)
