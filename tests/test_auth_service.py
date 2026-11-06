import os
from datetime import datetime, timedelta, timezone

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.core.password_security import verify_password
from app.models.otp import EmailOTP
from app.models.refresh_token import RefreshToken
from app.models.users import User
from app.services.auth_services import AuthService, SessionInvalid
from app.services.otp_services import issue_email_otp, verify_email_otp
from app.utils.otp import verify_otp_hash


engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
Session = sessionmaker(bind=engine)
Base.metadata.create_all(engine)


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


class BackgroundTasks:
    def __init__(self):
        self.tasks = []

    def add_task(self, function, *args):
        self.tasks.append((function, args))


def test_registration_identity_and_email_verification():
    db = Session()
    service = AuthService()
    identity = service.register_user(db, "Person@Example.com", "Person", "a strong password")
    assert identity.user_id
    assert identity.email == "person@example.com"
    assert db.query(User).filter(User.user_id == identity.user_id).one().id != identity.user_id

    background = BackgroundTasks()
    issue_email_otp(db, identity.user_id, background)
    assert len(background.tasks) == 1
    _, args = background.tasks[0]
    otp = args[1]
    assert verify_otp_hash(otp, db.query(EmailOTP).one().otp_hash)
    verify_email_otp(db, identity.email, otp)
    assert service.get_identity(db, identity.user_id).is_verified is True
    db.close()


def verified_user(db, service):
    identity = service.register_user(db, "login@example.com", "Login", "correct password")
    user = db.query(User).filter(User.user_id == identity.user_id).one()
    user.is_verified = True
    db.commit()
    return identity


def test_login_multiple_sessions_rotation_reuse_and_logout():
    db = Session()
    service = AuthService()
    identity = verified_user(db, service)
    first = service.authenticate_user(db, identity.email, "correct password")
    second = service.authenticate_user(db, identity.email, "correct password")
    assert first.refresh_token != second.refresh_token

    rotated = service.refresh_session(db, first.refresh_token)
    assert rotated.refresh_token != first.refresh_token
    try:
        service.refresh_session(db, first.refresh_token)
    except SessionInvalid:
        pass
    else:
        raise AssertionError("refresh-token reuse was accepted")

    service.revoke_session(db, second.refresh_token)
    rows = db.query(RefreshToken).all()
    assert all(row.revoked_at is not None for row in rows)
    db.close()


def test_password_change_and_deactivation_revoke_sessions():
    db = Session()
    service = AuthService()
    identity = verified_user(db, service)
    session = service.authenticate_user(db, identity.email, "correct password")
    service.change_password(db, identity.user_id, "correct password", "new password")
    assert verify_password("new password", db.query(User).one().hashed_password)
    assert db.query(RefreshToken).one().revoked_at is not None

    identity2 = service.get_identity(db, identity.user_id)
    service.deactivate_user(db, identity2.user_id)
    assert service.get_identity(db, identity.user_id).is_active is False
    db.close()
