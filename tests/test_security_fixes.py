import logging
import os

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("AUTH_DATABASE_URL", "sqlite:///:memory:")

import kathayati
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from os_auth import kathayati_worker
from os_auth.core.database import Base, get_db
from os_auth.main import app
from os_auth.models.users import User
from os_auth.services import auth_services, otp_services
from os_auth.services.auth_services import AuthService, InvalidCredentials
from os_auth.utils.rate_limit import Limit, SlidingWindowLimiter, limiter

PASSWORD = "correct password"
EMAIL = "person@example.com"


@pytest.fixture
def factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False)
    engine.dispose()


@pytest.fixture
def client(factory):
    def override_db():
        with factory() as db:
            yield db

    limiter.clear()
    app.dependency_overrides[get_db] = override_db
    # https, because the refresh cookie is Secure.
    yield TestClient(app, base_url="https://auth.example.com")
    app.dependency_overrides.clear()
    limiter.clear()


@pytest.fixture
def sent(monkeypatch):
    messages = []
    monkeypatch.setattr(
        otp_services,
        "_send_otp_email",
        lambda email, otp, *, template: messages.append((email, otp, template)),
    )
    return messages


def add_user(factory, email=EMAIL, *, verified=True):
    with factory() as db:
        identity = AuthService().register_user(db, email, email, PASSWORD)
        db.query(User).filter(User.user_id == identity.user_id).one().is_verified = verified
        db.commit()
        return identity


def login(client, password=PASSWORD, email=EMAIL):
    return client.post("/auth/login", json={"email": email, "password": password})


def use_token(client, token):
    """Any authenticated route: a wrong current password proves the token was accepted."""
    return client.post(
        "/auth/reset-password",
        headers={"Authorization": f"Bearer {token}"},
        json={"current_password": "not it", "new_password": "another password"},
    ).json()["detail"]


TOKEN_ACCEPTED = "Invalid email or password"
SESSION_ENDED = "Session ended"


def test_repeated_failed_logins_are_limited_for_known_and_unknown_accounts(client, factory):
    add_user(factory)
    for email in (EMAIL, "nobody@example.com"):
        replies = [login(client, "wrong", email) for _ in range(6)]
        assert [reply.status_code for reply in replies] == [401] * 5 + [429]
        assert int(replies[-1].headers["retry-after"]) > 0


def test_successful_logins_are_not_limited(client, factory):
    add_user(factory)
    for _ in range(4):
        assert login(client, "wrong").status_code == 401
    assert all(login(client).status_code == 200 for _ in range(8))


def test_limiter_recovers_after_the_window():
    clock = [0.0]
    window = SlidingWindowLimiter(lambda: clock[0])
    limits = [Limit(("k",), 2, 60)]
    assert window.acquire(limits) is None
    assert window.acquire(limits) is None
    assert window.acquire(limits) == 60
    clock[0] = 60.0
    assert window.acquire(limits) is None


def test_code_requests_give_the_same_reply_for_every_account(client, factory, sent):
    add_user(factory)
    add_user(factory, "unverified@example.com", verified=False)
    emails = (EMAIL, "unverified@example.com", "nobody@example.com")
    for path in ("/auth/resend-otp", "/auth/password-reset/request"):
        first = [client.post(path, json={"email": email}) for email in emails]
        second = [client.post(path, json={"email": email}) for email in emails]
        assert {(r.status_code, r.text) for r in first} == {(200, first[0].text)}
        assert {(r.status_code, r.text) for r in second} == {(429, second[0].text)}
    assert [(email, template) for email, _, template in sent] == [
        ("unverified@example.com", "auth-email-verification"),
        (EMAIL, "auth-password-reset"),
        ("unverified@example.com", "auth-password-reset"),
    ]


def test_verify_email_does_not_reveal_verified_accounts(client, factory):
    add_user(factory)
    replies = [
        client.post("/auth/verify-email", json={"email": email, "otp": "123456"})
        for email in (EMAIL, "nobody@example.com")
    ]
    assert {(r.status_code, r.text) for r in replies} == {(400, replies[0].text)}


def test_unknown_account_costs_one_password_verification(monkeypatch, factory):
    calls = []
    real_verify = auth_services.verify_password
    auth_services._dummy_password_hash()
    monkeypatch.setattr(
        auth_services, "verify_password", lambda *a: calls.append("verify") or real_verify(*a)
    )
    monkeypatch.setattr(
        auth_services, "hash_password", lambda *_: pytest.fail("extra hashing leaks timing")
    )
    with factory() as db, pytest.raises(InvalidCredentials):
        AuthService().authenticate_user(db, "nobody@example.com", "guess")
    assert calls == ["verify"]


def test_logout_ends_a_session_that_was_just_renewed(client, factory):
    add_user(factory)
    login(client)
    stale_cookie = client.cookies["refresh_token"]
    renewed = client.post("/auth/refresh").json()["access_token"]
    renewed_cookie = client.cookies["refresh_token"]
    assert use_token(client, renewed) == TOKEN_ACCEPTED

    client.cookies.clear()
    client.post("/auth/logout", headers={"Cookie": f"refresh_token={stale_cookie}"})

    assert use_token(client, renewed) == SESSION_ENDED
    reply = client.post("/auth/refresh", headers={"Cookie": f"refresh_token={renewed_cookie}"})
    assert reply.status_code == 401


def test_password_reset_and_change_end_existing_access_tokens(client, factory, sent):
    add_user(factory)
    before_reset = login(client).json()["access_token"]
    client.post("/auth/password-reset/request", json={"email": EMAIL})
    reply = client.post(
        "/auth/password-reset/confirm",
        json={"email": EMAIL, "otp": sent[-1][1], "new_password": "second password"},
    )
    assert reply.status_code == 200
    assert use_token(client, before_reset) == SESSION_ENDED

    before_change = login(client, "second password").json()["access_token"]
    changed = client.post(
        "/auth/reset-password",
        headers={"Authorization": f"Bearer {before_change}"},
        json={"current_password": "second password", "new_password": "third password"},
    )
    assert changed.status_code == 204
    assert use_token(client, before_change) == SESSION_ENDED


def test_login_fails_when_password_is_reset_after_it_was_checked(monkeypatch, factory):
    add_user(factory)
    real_check = auth_services._verify_credentials

    def check_then_reset(db, email, password):
        result = real_check(db, email, password)
        with factory() as other:
            user = other.query(User).one()
            user.hashed_password = auth_services.hash_password("reset meanwhile")
            other.commit()
        return result

    monkeypatch.setattr(auth_services, "_verify_credentials", check_then_reset)
    with factory() as db, pytest.raises(InvalidCredentials):
        AuthService().authenticate_user(db, EMAIL, PASSWORD)


@pytest.mark.parametrize("path", ["/auth/refresh", "/auth/logout"])
@pytest.mark.parametrize(
    ("headers", "allowed"),
    [
        ({"Origin": "https://evil.example"}, False),
        ({"Origin": "null"}, False),
        ({"Sec-Fetch-Site": "cross-site"}, False),
        ({"Origin": "http://localhost:5173"}, True),
        ({"Origin": "https://auth.example.com"}, True),
        ({}, True),
    ],
)
def test_cookie_routes_reject_other_websites(client, factory, path, headers, allowed):
    add_user(factory)
    login(client)
    status = client.post(path, headers=headers).status_code
    assert (status in {200, 204}) if allowed else (status == 403)


def test_enqueue_failures_do_not_log_the_payload(monkeypatch, caplog):
    secret = "482631"

    def explode(*_args, **_kwargs):
        raise RuntimeError(f"INSERT failed [parameters: {secret}]")

    monkeypatch.setattr("kathayati.api.get_store", explode)
    with caplog.at_level(logging.INFO), pytest.raises(Exception):
        kathayati.notify(
            template="auth-email-verification",
            channel="resend",
            recipient=EMAIL,
            data={"otp": secret},
            save_history=False,
        )
    logging.getLogger("kathayati").error("failed %s", RuntimeError(secret))
    assert secret not in caplog.text
    assert "stage=enqueue" in caplog.text


def test_worker_crash_is_redacted(monkeypatch, caplog, capsys):
    secret = "re_sensitive_test_key"

    def crash():
        raise RuntimeError(secret)

    monkeypatch.setattr(kathayati_worker, "load_dotenv", lambda: None)
    monkeypatch.setattr(kathayati_worker, "_run_worker", crash)
    with pytest.raises(SystemExit) as stopped:
        kathayati_worker.main()
    assert stopped.value.code == 1
    assert secret not in caplog.text + "".join(capsys.readouterr())
    assert "exception_class=RuntimeError" in caplog.text
