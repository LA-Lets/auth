# Auth platform module

Auth owns identity and authentication for the modular monolith. It owns user registration, login/logout, email verification, password changes, account lifecycle, sessions, refresh tokens, and basic identity information. Roles, permissions, departments, task data, OMS data, and notification delivery do not belong here.

## Public identity contract

Every user has a stable, globally unique `user_id` (UUID). The integer `users.id` is an Auth-internal primary key and must not cross a module boundary. Other modules store and exchange `user_id`, and do not import or mutate Auth ORM models.

The application service in `os_auth.services.auth_services.AuthService` is the reusable interface.

Compatibility note: the previous package import path `app.services.auth_services.AuthService` is replaced by `os_auth.services.auth_services.AuthService` to avoid package-name collisions in a shared FastAPI monolith.

Install the package from this repository with:

```bash
python -m pip install -e .
```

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

The migration-only `create_legacy_identity(...)` service operation requires a trusted owner-attestation context and creates the identity and verification provenance together. Existing identities are not linked or attested by email match; the caller must first validate an explicit canonical UUID mapping. This operation is not exposed by an HTTP route.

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
export AUTH_DATABASE_URL="postgresql+psycopg://user:password@localhost:5432/auth"
export ACM_AUTHORIZATION_URL="https://acm.example.com"
export ACM_AUTHORIZATION_TOKEN="<shared-random-service-secret>"
export JWT_PRIVATE_KEY="$(cat private-key.pem)"
export JWT_PUBLIC_KEY="$(cat public-key.pem)"
export JWT_ISSUER="la-lets.auth"
export JWT_AUDIENCE="la-lets.platform"
export OTP_SECRET="a-long-random-otp-secret"
export COOKIE_SECURE=true
export AUTO_CREATE_TABLES=false
```

`APP_ENV` must be explicitly set to `development`, `test`, or `production`. Development/test may generate an ephemeral Ed25519 key pair only when both keys are absent; tokens are invalidated when the process restarts. Production requires PostgreSQL plus configured signing keys and OTP secret. No production secret is hardcoded.

When Auth and ACM run as separate local processes, configure a stable shared
Ed25519 key pair: Auth needs `JWT_PRIVATE_KEY` to issue tokens, and ACM needs
the matching `JWT_PUBLIC_KEY` to verify them. ACM may be configured with only
the public key; the Auth configuration must not generate a replacement pair
when just one key is supplied. Do not rely on independently generated
development key pairs across processes, because they will not verify one
another's tokens.

## Database ownership and migration

Auth owns the `users`, `refresh_tokens`, and `email_otps` tables. Refresh tokens are stored as SHA-256 hashes, support multiple device families, rotate transactionally, and detect reuse by revoking the complete token family. Logout revokes one session. Password changes, deactivation, and other security-sensitive changes revoke all sessions.

For local development, create a dedicated PostgreSQL database for Auth; do not point Auth at the TMS or ACM database:

```sql
CREATE USER auth_dev WITH PASSWORD 'replace-with-a-local-password';
CREATE DATABASE auth_dev OWNER auth_dev;
```

Set `APP_ENV=development` and `AUTH_DATABASE_URL=postgresql+psycopg://auth_dev:your-local-password@localhost:5432/auth_dev`. Auth requires `AUTH_DATABASE_URL` and does not read or fall back to `DATABASE_URL`. See `.env.example` for a safe template.

For a fresh installation, apply `migrations/001_initial_schema.sql` followed
by `migrations/production/003_verification_provenance_production.sql` with the
project's PostgreSQL migration process using that exact allow-listed order.
For an existing database, inspect and adopt its schema before applying only
the production provenance migration. Do not run every numbered file
automatically or use a generic numbered-file glob: explicitly exclude
`migrations/002_legacy_verification_provenance.sql` from production. If that
development/test migration has already run, pause adoption and review every
non-NULL provenance value against independent evidence. Do not automatically
rewrite any such values. See
[`migrations/README.md`](./migrations/README.md) for the exact order and
adoption steps.

The production migration records missing historical provenance as `unknown`;
it never asserts a past verification method or changes verification state,
refresh-token rows, or OTP rows. The `otp` server default applies to future
rows only. The existing numbered 002 file is for local/development/test only.
`AUTO_CREATE_TABLES` is enabled by default outside production and disabled in
production so schema changes remain explicit.

## HTTP API

The `/auth` API exposes these routes:

- `POST /auth/register` (requires a bearer token with the ACM permission `auth.users.register`)
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`
- `POST /auth/reset-password`
- `POST /auth/verify-email`
- `POST /auth/resend-otp`
- `GET /auth/users` (requires a bearer token with the ACM permission `auth.users.list`; includes inactive accounts and returns only `user_id`, `username`, and `email`)

Refresh tokens are HttpOnly cookies. `COOKIE_SECURE`, `CROSS_SITE`, and `REFRESH_TOKEN_EXPIRE_DAYS` control cookie behavior and lifetime.
Registration and user listing require `ACM_AUTHORIZATION_URL` (the ACM base
URL) and `ACM_AUTHORIZATION_TOKEN` in Auth. Configure the same service token
in ACM. Auth calls ACM's protected authorization endpoint over HTTPS; it does
not require the ACM package or direct database access. These routes fail
closed with `503` when ACM is unavailable.
Synchronize the permissions declared in
[`os_auth/integration/acm_permissions.py`](./os_auth/integration/acm_permissions.py)
for the Auth service, then assign them to the appropriate ACM roles.
Registration requires an existing authenticated user authorized to create
accounts. Login, refresh, logout, and email-verification routes remain usable
without an ACM role.

## OTP email delivery

Auth queues verification messages through Kathayati's public `notify()` API
using the `resend` channel and the packaged
`os_auth/notification_templates/auth-email-verification.md` template. Auth
depends on the Kathayati repository at a pinned revision; it does not depend
directly on the Resend SDK.

Configure these Kathayati environment variables in the process or an
untracked `.env` file:

- `KATHAYATI_DATABASE_URL`: a dedicated notification-queue database URL. Do
  not point it at Auth's database unless you explicitly intend the
  `kathayati_notifications` table to be created there.
- `KATHAYATI_TEMPLATE_DIR`: template directory; the example is relative to the
  Auth repository root. Set an absolute path when the process working
  directory differs.
- `KATHAYATI_FROM_ADDRESS`: sender name and address.
- `KATHAYATI_RESEND_API_KEY`: Resend API key used by Kathayati's Resend
  channel.

`.env.example` contains placeholders only. Verify the sender's domain with
Resend and publish its required DNS records before using that address.

Kathayati queues notifications; it does not deliver them in the Auth request.
The Kathayati database must already have its queue table initialized with
Kathayati's `kathayati init-db` command. This integration does not
run that command or modify Auth's schema. Run the worker using
`auth-kathayati-worker` (or `python -m os_auth.kathayati_worker`) rather than
the raw Kathayati worker command: the Auth launcher logs only the failure
stage, exception class, and a sanitized category. It never logs exception
messages, rendered payloads, OTPs, API keys, passwords, or database URLs. A
queued notification may contain the rendered OTP while pending or retrying,
so restrict access to the notification database.
Kathayati may retain provider failure text in its queue record; do not expose
notification inspection data through an API. The worker retries provider
failures asynchronously; Auth reports a generic `503` only when it cannot
queue the notification. Successful queuing does not guarantee eventual
delivery.

OTP generation, HMAC hashing, persistence, the 10-minute expiry, attempt
limits, and resend cooldown remain owned by Auth and are unchanged. Delivery
does not verify an account automatically, and no endpoint exposes an OTP for
development.

Auth can also publish lightweight lifecycle events for `user.created`,
`user.deactivated`, and `user.deleted`. Access Control should consume
`user_id` and make authorization decisions in its own module.

Legacy owner-attestation is separate from OTP verification. The controlled migration operator must supply `LEGACY_OWNER_ATTESTATION_SECRET` outside source control and provide an actor and reason for each attestation. The in-process authority context prevents ordinary registration/API callers from marking accounts owner-attested, but is not a security boundary against unrestricted process access.

Run tests with:

```bash
python -m pip install -e '.[test]'
pytest -q
```

## Deployment security settings

- `ALLOWED_ORIGINS`: comma-separated websites that may call the API from a browser. `/auth/refresh` and `/auth/logout` refuse requests sent from any other website.
- `FORWARDED_ALLOW_IPS`: proxies whose `X-Forwarded-For` header is believed. The container trusts Docker's private networks by default; set it to the gateway's address to narrow it. Login and code limits depend on this address being right.
- Login and code limits are counted in memory, separately in each server process.
- `.env` is never copied into the image. Supply settings through the environment or mount the file at `/app/.env`; values from the environment win.
