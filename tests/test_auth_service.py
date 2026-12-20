import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("AUTH_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("LEGACY_OWNER_ATTESTATION_SECRET", "test-only-owner-attestation-credential")

import pytest
import kathayati
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi import HTTPException

from os_auth.core.database import Base
from os_auth.core.password_security import hash_password, verify_password
from os_auth.models.otp import EmailOTP
from os_auth.models.refresh_token import RefreshToken
from os_auth.models.users import User
from os_auth.services.auth_services import (
    AuthError,
    AuthService,
    LegacyOwnerAttestedVerificationContext,
    SessionInvalid,
)
from os_auth.services import otp_services
from os_auth.services.otp_services import (
    EmailDeliveryError,
    issue_email_otp,
    verify_email_otp,
)
from os_auth import kathayati_worker
from os_auth.routes.auth_router import register
from os_auth.routes.otp_routes import ResendIn, resend_otp
from os_auth.shcema.auth_shcema import RegisterIn
from os_auth.utils.otp import verify_otp_hash


engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
Session = sessionmaker(bind=engine)
Base.metadata.create_all(engine)


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


def test_registration_identity_and_email_verification(monkeypatch):
    db = Session()
    service = AuthService()
    identity = service.register_user(db, "Person@Example.com", "Person", "a strong password")
    assert identity.user_id
    assert identity.email == "person@example.com"
    assert db.query(User).filter(User.user_id == identity.user_id).one().id != identity.user_id

    delivery_calls = []

    def record_delivery(email, otp):
        delivery_calls.append((email, otp))

    monkeypatch.setattr(otp_services, "send_otp_verifie_email", record_delivery)
    issue_email_otp(db, identity.user_id)
    assert len(delivery_calls) == 1
    otp = delivery_calls[0][1]
    assert delivery_calls == [(identity.email, otp)]
    assert verify_otp_hash(otp, db.query(EmailOTP).one().otp_hash)
    assert service.get_identity(db, identity.user_id).is_verified is False
    verify_email_otp(db, identity.email, otp)
    assert service.get_identity(db, identity.user_id).is_verified is True
    db.close()


def test_list_identities_includes_inactive_accounts_without_secrets():
    db = Session()
    service = AuthService()
    active = service.register_user(
        db, "active@example.com", "Active", "a strong password"
    )
    inactive = service.register_user(
        db, "inactive@example.com", "Inactive", "another strong password"
    )
    inactive_user = db.query(User).filter(User.user_id == inactive.user_id).one()
    inactive_user.is_active = False
    db.commit()

    identities = service.list_identities(db)

    assert {identity.user_id for identity in identities} == {
        active.user_id,
        inactive.user_id,
    }
    assert next(
        identity for identity in identities if identity.user_id == inactive.user_id
    ).is_active is False
    assert all(not hasattr(identity, "hashed_password") for identity in identities)
    db.close()


def test_otp_email_uses_kathayati_notification_api(monkeypatch):
    otp = "482631"
    calls = []
    monkeypatch.setattr(
        kathayati,
        "notify",
        lambda **kwargs: calls.append(kwargs),
    )

    otp_services.send_otp_verifie_email("person@example.com", otp)

    assert calls == [
        {
            "template": "auth-email-verification",
            "channel": "resend",
            "recipient": "person@example.com",
            "data": {"otp": otp},
            "save_history": False,
        }
    ]


def test_otp_email_template_contains_verification_instructions():
    template = (
        Path(__file__).parents[1]
        / "os_auth"
        / "notification_templates"
        / "auth-email-verification.md"
    ).read_text(encoding="utf-8")

    assert "subject: Verify your email address" in template
    assert "{{ otp }}" in template
    assert "expires in 10 minutes" in template
    assert "Do not share it with anyone" in template


def test_kathayati_enqueue_failure_hides_sensitive_details(monkeypatch, caplog):
    api_key = "re_sensitive_test_key"
    otp = "482631"

    def fail_notify(**kwargs):
        raise kathayati.NotifyError(f"provider detail {api_key} {otp}")

    monkeypatch.setattr(kathayati, "notify", fail_notify)

    with pytest.raises(EmailDeliveryError) as error:
        otp_services.send_otp_verifie_email("person@example.com", otp)

    assert str(error.value) == "OTP notification could not be queued."
    assert api_key not in str(error.value)
    assert otp not in str(error.value)
    assert api_key not in caplog.text
    assert otp not in caplog.text


def test_kathayati_worker_failure_log_is_redacted(monkeypatch, caplog):
    api_key = "re_sensitive_test_key"
    otp = "482631"

    def emit_sensitive_failures():
        logger = logging.getLogger("kathayati.worker")
        delivery_error = kathayati.DeliveryError(
            f"provider detail {api_key} with OTP {otp}"
        )
        logger.warning(
            "notification %s attempt %s failed (%s); retry in %.0fs",
            "opaque-id",
            1,
            delivery_error,
            30.0,
        )
        config_error = kathayati.ConfigurationError(
            f"configuration detail {api_key} with OTP {otp}"
        )
        logger.error(
            "notification %s failed after %s attempts: %s",
            "opaque-id",
            5,
            config_error,
        )
        for provider_exception_name in ("InvalidApiKeyError", "ValidationError"):
            provider_exception = type(
                provider_exception_name,
                (Exception,),
                {},
            )(f"provider detail {api_key} with OTP {otp}")
            permanent_error = kathayati.PermanentDeliveryError(
                f"delivery detail {api_key} with OTP {otp}"
            )
            permanent_error.__cause__ = provider_exception
            logger.error(
                "notification %s failed permanently: %s",
                "opaque-id",
                permanent_error,
            )
        database_error = OperationalError(
            "SELECT 1",
            {"database_password": api_key},
            RuntimeError(f"database detail {api_key} with OTP {otp}"),
        )
        try:
            raise database_error
        except OperationalError:
            logger.exception("worker loop error")

    monkeypatch.setattr(kathayati_worker, "load_dotenv", lambda: None)
    monkeypatch.setattr(kathayati_worker, "_run_worker", emit_sensitive_failures)
    with caplog.at_level(logging.WARNING, logger="kathayati.worker"):
        kathayati_worker.main()

    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "kathayati.worker"
    ]
    assert messages == [
        "Kathayati failure stage=delivery exception_class=DeliveryError category=provider_transient",
        "Kathayati failure stage=delivery exception_class=ConfigurationError category=configuration",
        "Kathayati failure stage=delivery exception_class=PermanentDeliveryError category=provider_auth",
        "Kathayati failure stage=delivery exception_class=PermanentDeliveryError category=provider_rejected",
        "Kathayati failure stage=worker_loop exception_class=OperationalError category=database",
    ]
    assert api_key not in caplog.text
    assert otp not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


@pytest.mark.parametrize("route_name", ["register", "resend"])
def test_delivery_failure_is_returned_without_sensitive_details(
    monkeypatch, route_name
):
    api_key = "re_sensitive_test_key"
    otp = "482631"

    def fail_delivery(email, generated_otp):
        raise EmailDeliveryError(f"provider response {api_key} {generated_otp}")

    monkeypatch.setattr(otp_services, "send_otp_verifie_email", fail_delivery)
    db = Session()

    with pytest.raises(HTTPException) as error:
        if route_name == "register":
            register(
                RegisterIn(
                    email="new@example.com",
                    full_name="New User",
                    password="a strong password",
                ),
                db,
            )
        else:
            identity = AuthService().register_user(
                db,
                "resend@example.com",
                "Resend User",
                "a strong password",
            )
            resend_otp(ResendIn(email=identity.email), db)

    assert error.value.status_code == 503
    assert error.value.detail == "Verification email could not be delivered."
    assert api_key not in str(error.value.detail)
    assert otp not in str(error.value.detail)
    assert db.query(EmailOTP).count() == 1
    persisted_user = db.query(User).one()
    assert persisted_user.is_verified is False
    db.close()


@pytest.mark.parametrize("route_name", ["register", "resend"])
def test_email_routes_keep_success_response_contract(monkeypatch, route_name):
    monkeypatch.setattr(otp_services, "send_otp_verifie_email", lambda email, otp: None)
    db = Session()

    if route_name == "register":
        response = register(
            RegisterIn(
                email="success@example.com",
                full_name="Success User",
                password="a strong password",
            ),
            db,
        )
        expected = {
            "message": "Account created. Check your email for the verification code."
        }
    else:
        identity = AuthService().register_user(
            db,
            "resend-success@example.com",
            "Resend Success",
            "a strong password",
        )
        response = resend_otp(ResendIn(email=identity.email), db)
        expected = {"message": "If the account exists, a new code was sent."}

    assert response == expected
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


def test_trusted_legacy_attestation_sets_verification_provenance():
    db = Session()
    service = AuthService()
    identity = service.register_user(db, "legacy@example.com", "legacy", "legacy password")

    context = LegacyOwnerAttestedVerificationContext.from_trusted_migration(
        actor="migration-operator",
        reason="owner-attested legacy verification",
        operator_credential=os.environ["LEGACY_OWNER_ATTESTATION_SECRET"],
    )

    updated = service.apply_legacy_owner_attestation(db, identity.user_id, context)
    user = db.query(User).filter(User.user_id == identity.user_id).one()

    assert updated.is_verified is True
    assert user.is_verified is True
    assert user.verification_provenance == "legacy_owner_attested"
    assert user.verification_reason == "owner-attested legacy verification"
    db.close()


def test_legacy_password_hash_can_be_preserved_when_compatible():
    db = Session()
    service = AuthService()
    identity = service.register_user(db, "preserve@example.com", "preserve", "legacy-password")
    legacy_hash = hash_password("legacy-password")

    preserved = service.preserve_legacy_password(
        db,
        identity.user_id,
        password="legacy-password",
        legacy_hash=legacy_hash,
    )

    assert preserved is True
    assert verify_password("legacy-password", db.query(User).filter(User.user_id == identity.user_id).one().hashed_password)
    db.close()


def test_untrusted_legacy_attestation_is_rejected():
    db = Session()
    service = AuthService()
    identity = service.register_user(db, "untrusted@example.com", "untrusted", "legacy password")

    with pytest.raises(PermissionError):
        LegacyOwnerAttestedVerificationContext.from_trusted_migration(
            actor="ordinary-user",
            reason="manual verification",
            operator_credential="not-the-trusted-token",
        )

    with pytest.raises(PermissionError):
        service.apply_legacy_owner_attestation(
            db,
            identity.user_id,
            LegacyOwnerAttestedVerificationContext(
                actor="ordinary-user",
                reason="manual verification",
                timestamp=datetime.now(timezone.utc),
                provenance="legacy_owner_attested",
                _token="not-the-trusted-token",
            ),
        )
    db.close()


def test_legacy_identity_lookup_does_not_attest_existing_email_match():
    db = Session()
    service = AuthService()
    identity = service.register_user(db, "unmapped-legacy@example.com", "unmapped", "existing password")
    context = LegacyOwnerAttestedVerificationContext.from_trusted_migration(
        actor="migration-operator",
        reason="owner-attested legacy verification",
        operator_credential=os.environ["LEGACY_OWNER_ATTESTATION_SECRET"],
    )

    with pytest.raises(AuthError, match="explicit UUID mapping"):
        service.find_or_create_legacy_identity(
            db,
            email=" UNMAPPED-LEGACY@example.com ",
            username="legacy-copy",
            password="existing password",
            verification_context=context,
        )

    user = db.query(User).filter(User.user_id == identity.user_id).one()
    assert user.is_verified is False
    assert user.verification_provenance == "pending_email_verification"
    db.close()


def test_register_disambiguates_duplicate_username():
    db = Session()
    service = AuthService()

    first = service.register_user(db, "first@example.com", "Same Name", "a strong password")
    second = service.register_user(db, "second@example.com", "Same Name", "a strong password")
    assert first.username == "Same Name"
    assert second.username.startswith("Same Name-")
    assert second.username != first.username
    db.close()
