# Auth platform module

Auth owns identity and authentication for the modular monolith. It owns user registration, login/logout, email verification, password changes, account lifecycle, sessions, refresh tokens, and basic identity information. Roles, permissions, departments, task data, OMS data, and notification delivery do not belong here.

## Public identity contract

Every user has a stable, globally unique `user_id` (UUID). The integer `users.id` is an Auth-internal primary key and must not cross a module boundary. Other modules store and exchange `user_id`, and do not import or mutate Auth ORM models.

The application service in `app.services.auth_services.AuthService` is the reusable interface:

- `register_user(db, email, username, password)`
- `authenticate_user(db, email, password)`
- `verify_access_token(token)`
- `refresh_session(db, refresh_token)`
- `revoke_session(db, refresh_token)`
- `revoke_all_sessions(db, user_id)`
- `get_identity(db, user_id)`
- `change_password(db, user_id, current_password, new_password)`
- `deactivate_user(db, user_id)`
- `delete_user(db, user_id)`

The service raises `AuthError` subclasses and does not depend on FastAPI request or response objects. FastAPI routes are HTTP adapters that translate those errors and manage cookies.

A future `adv-todo` module should consume identity like this:

```python
claims = auth_service.verify_access_token(access_token)
identity = auth_service.get_identity(db, claims["sub"])
# adv-todo applies its own task authorization; Auth supplies identity only.
```

## JWT contract

Access tokens are Ed25519 (`EdDSA`) JWTs containing:

- `sub`: public user UUID
- `iss`: `JWT_ISSUER` (default `la-lets.auth`)
- `aud`: `JWT_AUDIENCE` (default `la-lets.platform`)
- `iat`, `exp`: issued and expiration timestamps
- `jti`: unique token identifier

Auth signs with `JWT_PRIVATE_KEY`. Other modules verify with `JWT_PUBLIC_KEY` only. Verification checks the signature, issuer, audience, required claims, and expiration. No roles or permissions are placed in tokens.

For production, set PEM values through secret management, with newline characters escaped when supplied in an environment variable:

```bash
export APP_ENV=production
export DATABASE_URL="postgresql+psycopg://user:password@localhost:5432/auth"
export JWT_PRIVATE_KEY="$(cat private-key.pem)"
export JWT_PUBLIC_KEY="$(cat public-key.pem)"
export JWT_ISSUER="la-lets.auth"
export JWT_AUDIENCE="la-lets.platform"
export OTP_SECRET="a-long-random-otp-secret"
export COOKIE_SECURE=true
export AUTO_CREATE_TABLES=false
```

Development generates an ephemeral Ed25519 key pair when keys are not supplied; tokens are invalidated when the process restarts. No production secret is hardcoded.

## Database ownership and migration

Auth owns the `users`, `refresh_tokens`, and `email_otps` tables. Refresh tokens are stored as SHA-256 hashes, support multiple device families, rotate transactionally, and detect reuse by revoking the complete token family. Logout revokes one session. Password changes, deactivation, and other security-sensitive changes revoke all sessions.

Apply the numbered SQL files in `migrations/` with the project's PostgreSQL migration runner for a fresh installation. `migrations/001_initial_schema.sql` creates the Auth-owned tables with UUID identity from the start; it contains no legacy-user backfill or role migration. `AUTO_CREATE_TABLES` is enabled by default outside production and disabled in production so schema changes remain explicit.

## HTTP API

The existing `/auth` routes remain available for independent module development:

- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`
- `POST /auth/reset-password`
- `POST /auth/verify-email`
- `POST /auth/resend-otp`

Refresh tokens are HttpOnly cookies. `COOKIE_SECURE`, `CROSS_SITE`, and `REFRESH_TOKEN_EXPIRE_DAYS` control cookie behavior and lifetime.

## Extension points

Notification delivery is intentionally not implemented. `issue_email_otp` currently accepts a delivery task boundary; a notification module can subscribe there later without becoming an Auth dependency. Auth can also publish lightweight lifecycle events for `user.created`, `user.deactivated`, and `user.deleted`. Access Control should consume `user_id` and make authorization decisions in its own module. Neither integration is implemented here.

Run tests with:

```bash
pytest -q
```
