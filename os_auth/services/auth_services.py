import hmac
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from os_auth.core.config import REFRESH_TOKEN_EXPIRE_DAYS
from os_auth.core.password_security import hash_password, password_needs_rehash, verify_password
from os_auth.core.token_security import (
    create_access_token,
    decode_access_token,
    hash_refresh_token,
    new_refresh_token,
)
from os_auth.models.refresh_token import RefreshToken
from os_auth.models.users import User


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


@dataclass(frozen=True, slots=True)
class LegacyOwnerAttestedVerificationContext:
    actor: str
    reason: str
    timestamp: datetime
    provenance: str = "legacy_owner_attested"
    _token: str = ""

    @classmethod
    def from_trusted_migration(
        cls,
        *,
        actor: str,
        reason: str,
        timestamp: datetime | None = None,
        operator_credential: str,
    ) -> "LegacyOwnerAttestedVerificationContext":
        expected = os.getenv("LEGACY_OWNER_ATTESTATION_SECRET")
        if (
            not expected
            or not operator_credential
            or not hmac.compare_digest(operator_credential, expected)
        ):
            raise PermissionError("Trusted migration attestation is not configured or authorized.")
        if not actor or not reason:
            raise ValueError("Legacy verification requires a trusted actor and reason.")
        return cls(
            actor=actor,
            reason=reason,
            timestamp=timestamp or now(),
            provenance="legacy_owner_attested",
            _token=operator_credential,
        )


class AuthService:
    """Application-level identity API; HTTP adapters should call this class."""

    def _unique_username(self, db, base_username: str) -> str:
        candidate = base_username.strip() or "user"
        while db.query(User.id).filter(User.username == candidate).first() is not None:
            candidate = f"{base_username.strip() or 'user'}-{uuid4().hex[:6]}"
        return candidate

    def register_user(self, db, email: str, username: str, password: str) -> Identity:
        normalized_email = _normalize_email(email)
        if get_user_by_email(db, normalized_email):
            raise AuthError("An account with this email already exists")

        base_username = username.strip() or "user"
        password_hash = hash_password(password)
        for attempt in range(10):
            candidate = (
                self._unique_username(db, base_username)
                if attempt == 0
                else f"{base_username}-{uuid4().hex[:6]}"
            )
            user = User(
                username=candidate,
                email=normalized_email,
                hashed_password=password_hash,
                is_verified=False,
                is_active=True,
                verification_provenance="pending_email_verification",
            )
            db.add(user)
            try:
                db.commit()
                db.refresh(user)
                return _identity(user)
            except IntegrityError as exc:
                db.rollback()
                if get_user_by_email(db, normalized_email):
                    raise AuthError("An account with this email already exists") from exc
                continue
        raise AuthError("Could not allocate a unique username. Please retry.")

    def get_user_by_email(self, db, email: str):
        return get_user_by_email(db, email)

    def find_users_by_normalized_email(self, db, email: str) -> list[User]:
        normalized_email = _normalize_email(email)
        return db.query(User).filter(func.lower(func.trim(User.email)) == normalized_email).all()

    def create_legacy_identity(
        self,
        db,
        *,
        email: str,
        username: str,
        password: str,
        verification_context: LegacyOwnerAttestedVerificationContext,
    ) -> Identity:
        _validate_legacy_verification_context(verification_context)
        normalized_email = _normalize_email(email)
        if not normalized_email or not password:
            raise AuthError("Email and password are required")
        if self.find_users_by_normalized_email(db, normalized_email):
            raise AuthError("An Auth identity already exists for this normalized email")

        user = User(
            username=username,
            email=normalized_email,
            hashed_password=hash_password(password),
            is_verified=True,
            is_active=True,
            verification_provenance=verification_context.provenance,
            verification_reason=verification_context.reason,
            verified_by=verification_context.actor,
            verified_at=verification_context.timestamp,
        )
        db.add(user)
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise
        db.refresh(user)
        return _identity(user)

    def apply_legacy_owner_attestation(
        self,
        db,
        user_id: UUID | str,
        verification_context: LegacyOwnerAttestedVerificationContext,
    ) -> Identity:
        _validate_legacy_verification_context(verification_context)

        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")

        user.is_verified = True
        user.verification_provenance = verification_context.provenance
        user.verification_reason = verification_context.reason
        user.verified_by = verification_context.actor
        user.verified_at = verification_context.timestamp
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise
        return _identity(user)

    def find_or_create_legacy_identity(
        self,
        db,
        *,
        email: str,
        username: str | None = None,
        password: str | None = None,
        verification_context: LegacyOwnerAttestedVerificationContext | None = None,
    ) -> Identity:
        normalized_email = _normalize_email(email)
        if self.find_users_by_normalized_email(db, normalized_email):
            raise AuthError(
                "Existing Auth identities require an explicit UUID mapping; "
                "email matching is insufficient."
            )

        if not normalized_email:
            raise AuthError("Email is required")
        if password is None:
            raise AuthError("Password is required for new legacy identity creation")

        created = self.register_user(
            db,
            normalized_email,
            username or normalized_email.split("@", 1)[0],
            password,
        )
        if verification_context is not None:
            return self.apply_legacy_owner_attestation(db, created.user_id, verification_context)
        return created

    def preserve_legacy_password(
        self,
        db,
        user_id: UUID | str,
        *,
        password: str,
        legacy_hash: str,
    ) -> bool:
        if not password or not legacy_hash:
            return False

        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        if not verify_password(password, legacy_hash):
            return False
        user.hashed_password = legacy_hash
        db.commit()
        return True

    def authenticate_user(self, db, email: str, password: str) -> TokenPair:
        user, verified_hash = _verify_credentials(db, email, password)
        return _issue_tokens(db, user.id, verified_hash, family_id=str(uuid4()))

    def verify_access_token(self, token: str) -> dict[str, Any]:
        return decode_access_token(token)

    def is_session_active(self, db, claims: dict[str, Any]) -> bool:
        """Return whether the sign-in session behind verified token claims is still open.

        Tokens without a session (issued before sessions were recorded) are rejected; the
        client recovers by refreshing.
        """
        session_id = claims.get("sid")
        if not isinstance(session_id, str) or not session_id:
            return False
        try:
            user_id = UUID(str(claims.get("sub")))
        except ValueError:
            return False
        return (
            db.query(RefreshToken.id)
            .join(User, User.id == RefreshToken.user_id)
            .filter(
                RefreshToken.family_id == session_id,
                User.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now(),
            )
            .first()
            is not None
        )

    def refresh_session(self, db, raw_token: str) -> TokenPair:
        return _refresh(db, raw_token)

    def revoke_session(self, db, raw_token: str) -> None:
        _revoke_session(db, raw_token)

    def revoke_all_sessions(self, db, user_id: UUID | str) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        lock_user(db, user.id)
        _revoke_all_sessions(db, user.id)
        db.commit()

    def get_identity(self, db, user_id: UUID | str) -> Identity | None:
        user = _get_user_by_public_id(db, user_id)
        return _identity(user) if user else None

    def list_identities(self, db) -> list[Identity]:
        users = db.query(User).order_by(User.user_id).all()
        return [_identity(user) for user in users]

    def change_password(
        self, db, user_id: UUID | str, current_password: str, new_password: str
    ) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        if not verify_password(current_password, user.hashed_password):
            raise InvalidCredentials()
        verified_hash = user.hashed_password
        new_hash = hash_password(new_password)
        user = lock_user(db, user.id)
        if not user or user.hashed_password != verified_hash:
            db.rollback()
            raise InvalidCredentials()
        user.hashed_password = new_hash
        _revoke_all_sessions(db, user.id)
        db.commit()

    def deactivate_user(self, db, user_id: UUID | str) -> None:
        user = _get_user_by_public_id(db, user_id)
        if not user:
            raise AuthError("User not found")
        user = lock_user(db, user.id)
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


def _normalize_email(email: str | None) -> str:
    return (email or "").strip().lower()


def _validate_legacy_verification_context(
    verification_context: LegacyOwnerAttestedVerificationContext,
) -> None:
    if not isinstance(verification_context, LegacyOwnerAttestedVerificationContext):
        raise PermissionError(
            "Only the trusted migration service may issue legacy owner attestation."
        )
    if verification_context.provenance != "legacy_owner_attested":
        raise PermissionError("Legacy owner attestation provenance is invalid.")
    expected = os.getenv("LEGACY_OWNER_ATTESTATION_SECRET")
    if (
        not expected
        or not verification_context._token
        or not hmac.compare_digest(verification_context._token, expected)
    ):
        raise PermissionError("Trusted migration attestation is not configured or authorized.")


def get_user_by_email(db, email):
    return db.query(User).filter(User.email == _normalize_email(email)).first()


def lock_user(db, internal_id: int) -> User | None:
    """Lock and re-read a user row.

    Sign-in, refresh, sign-out, and password changes all take this lock first, so a session
    cannot be created from state that a concurrent reset has already replaced.
    """
    return (
        db.query(User)
        .filter(User.id == internal_id)
        .with_for_update()
        .populate_existing()
        .first()
    )


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    return hash_password("unusable-auth-dummy-password")


def verify_credentials(db, email: str, password: str) -> User:
    return _verify_credentials(db, email, password)[0]


def _verify_credentials(db, email: str, password: str) -> tuple[User, str]:
    """Return the user and the exact password hash that the password was checked against."""
    user = get_user_by_email(db, email)
    if not user:
        # One verification, as for a real account, keeps timing comparable for unknown ones.
        verify_password(password, _dummy_password_hash())
        raise InvalidCredentials()
    verified_hash = user.hashed_password
    if not verify_password(password, verified_hash):
        raise InvalidCredentials()
    if not user.is_active:
        raise AccountDisabled()
    if not user.is_verified:
        raise EmailNotVerified()
    if password_needs_rehash(verified_hash):
        upgraded_hash = hash_password(password)
        user = lock_user(db, user.id)
        if not user or user.hashed_password != verified_hash:
            db.rollback()
            raise InvalidCredentials()
        user.hashed_password = upgraded_hash
        db.commit()
        verified_hash = upgraded_hash
    return user, verified_hash


def _issue_tokens(db, internal_user_id: int, verified_hash: str, family_id: str) -> TokenPair:
    user = lock_user(db, internal_user_id)
    if not user or user.hashed_password != verified_hash:
        # The password was changed or reset after it was checked.
        db.rollback()
        raise InvalidCredentials()
    if not user.is_active:
        db.rollback()
        raise AccountDisabled()
    public_id = user.user_id
    raw, hashed = new_refresh_token()
    session = RefreshToken(
        user_id=user.id,
        family_id=family_id,
        token_hash=hashed,
        expires_at=now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(session)
    db.commit()
    return TokenPair(create_access_token(public_id, family_id), raw)


def _lock_session(db, raw_token: str) -> tuple[User | None, RefreshToken | None]:
    """Lock the token's user, then the token, and return both as currently stored."""
    token_hash = hash_refresh_token(raw_token)
    owner_id = db.query(RefreshToken.user_id).filter_by(token_hash=token_hash).scalar()
    if owner_id is None:
        return None, None
    user = lock_user(db, owner_id)
    row = (
        db.query(RefreshToken)
        .filter_by(token_hash=token_hash)
        .with_for_update()
        .populate_existing()
        .first()
    )
    return user, row


def _refresh(db, raw_token: str) -> TokenPair:
    user, row = _lock_session(db, raw_token)
    if not row:
        raise SessionInvalid()
    if row.revoked_at:
        _revoke_family(db, row.family_id)
        raise SessionInvalid()
    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= now():
        row.revoked_at = now()
        db.commit()
        raise SessionInvalid()
    if not user or not user.is_active:
        row.revoked_at = now()
        db.commit()
        raise AccountDisabled()

    # Both revocation and replacement are committed together, preserving rotation atomicity.
    public_id = user.user_id
    family_id = row.family_id
    row.revoked_at = now()
    replacement_raw, replacement_hash = new_refresh_token()
    replacement = RefreshToken(
        user_id=user.id,
        family_id=family_id,
        token_hash=replacement_hash,
        expires_at=now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(replacement)
    db.flush()
    row.replaced_by = replacement.id
    db.commit()
    return TokenPair(create_access_token(public_id, family_id), replacement_raw)


def _revoke_session(db, raw_token: str) -> None:
    # The browser may have just rotated this token, so end its replacements as well.
    _, row = _lock_session(db, raw_token)
    if row:
        _revoke_family(db, row.family_id)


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
    return datetime.now(UTC)
