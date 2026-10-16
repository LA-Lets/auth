from datetime import datetime, timedelta, timezone
from uuid import uuid4
from fastapi import HTTPException, status
from app.core.password_security import hash_password, password_needs_rehash, verify_password
from app.core.token_security import (
    REFRESH_TOKEN_EXPIRE_DAYS,
    create_access_token,
    hash_refresh_token,
    new_refresh_token,
)
from app.models.refresh_token import RefreshToken
from app.models.users import User


class AuthService:
    def login(self, db, email, password):
        return login(db, email, password)

    def refresh(self, db, raw_token):
        return refresh(db, raw_token)

    def logout(self, db, raw_token):
        return logout(db, raw_token)


auth_service = AuthService()


def login(db, email, password):
    user = verify_credentials(db, email, password)       # raises 401 if wrong
    return issue_tokens(db, user, family_id=str(uuid4()))


def create_user(db, data):
    user = User(
        username=data.full_name,
        email=str(data.email).lower(),
        hashed_password=hash_password(data.password),
        user_role="user",
        is_verified=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def get_user_by_email(db, email):
    return db.query(User).filter(User.email == email.lower()).first()


def issue_tokens(db, user, family_id):
    raw, hashed = new_refresh_token()
    db.add(RefreshToken(user_id=user.id, family_id=family_id, token_hash=hashed,
                        expires_at=now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)))
    db.commit()
    return create_access_token(user.id, user.user_role), raw

def refresh(db, raw_token):
    row = db.query(RefreshToken).filter_by(token_hash=hash_refresh_token(raw_token)).first()
    if not row:
        raise HTTPException(401)
    if row.revoked_at:                                   
        revoke_family(db, row.family_id)
        raise HTTPException(401, "Session invalid")
    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < now():
        raise HTTPException(401)
    row.revoked_at = now()                               
    user = db.get(User, row.user_id)
    access, new_raw = issue_tokens(db, user, row.family_id)
    return access, new_raw

def logout(db, raw_token):
    row = db.query(RefreshToken).filter_by(token_hash=hash_refresh_token(raw_token)).first()
    if row:
        revoke_family(db, row.family_id)

def verify_credentials(db, email: str, password: str) -> User:
    user = db.query(User).filter(User.email == email.lower()).first()

    if not user:
        verify_password(password, _DUMMY_HASH)
        raise _invalid()

    if not verify_password(password, user.hashed_password):
        raise _invalid()

    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account disabled")

    if not user.is_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Email not verified")

    if password_needs_rehash(user.hashed_password):
        user.hashed_password = hash_password(password)
        db.commit()

    return user

def _invalid() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

def now() -> datetime:
    return datetime.now(timezone.utc)

def revoke_family(db, family_id):
    db.query(RefreshToken).filter(
        RefreshToken.family_id == family_id,
        RefreshToken.revoked_at.is_(None),
    ).update({"revoked_at": now()})
    db.commit()