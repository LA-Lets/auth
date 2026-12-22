# Auth Module API Contract

Authentication & Identity service (`os-auth`) HTTP API contract covering all authentication, session, user, and OTP routes with full route usage.

## Overview

- **Base URL (local)**: `http://127.0.0.1:8000` (or behind reverse proxy `/backend/lets/auth`)
- **API Prefix**: `/auth`
- **Content-Type**: `application/json`
- **Request Tracing**: Optional `X-Request-ID` header (generated as UUID if omitted and echoed in response headers).
- **Authentication**:
  - Access tokens are Bearer JWTs (`Authorization: Bearer <access_token>`), valid for 15 minutes (`expires_in: 900`) or until their session ends, whichever comes first. Logout, a password change or reset, and account deactivation end the session; call `/auth/refresh` or sign in again after a `401`.
  - Refresh tokens are stored in an `HttpOnly` cookie (`refresh_token`) managed automatically on `/auth/login`, `/auth/refresh`, and `/auth/logout`.
- **Authorization**: Admin routes enforce ACM RBAC permissions via `require_acm_permission(...)` (calling `os-acm`'s `/access-control/authorization/check`).
- **Common Error Responses**:
  - `400 Bad Request`: Invalid OTP, expired OTP, or business-rule error.
  - `401 Unauthorized`: Invalid credentials, missing/expired/invalid Bearer token or refresh cookie.
  - `403 Forbidden`: Unverified/disabled account, missing ACM permission, or a cookie request from a website that is not listed in `ALLOWED_ORIGINS`.
  - `409 Conflict`: Email already registered.
  - `422 Unprocessable Entity`: Request validation error or malformed JSON.
  - `429 Too Many Requests`: Too many login attempts, code requests, or code entries. Wait for the number of seconds in `Retry-After`.
  - `503 Service Unavailable`: Verification or password-reset email delivery failed.

---

## Route Summary

| Method | Path | Required Auth / Permission | Success Status | Description |
|---|---|---|---|---|
| `POST` | `/auth/register` | `auth.users.register` | `201` | Register a new user and send email verification OTP |
| `POST` | `/auth/login` | None | `200` | Authenticate with email/password, return access token & set refresh cookie |
| `POST` | `/auth/refresh` | `refresh_token` cookie | `200` | Rotate refresh cookie and issue a new access token |
| `POST` | `/auth/logout` | `refresh_token` cookie (optional) | `204` | Revoke refresh session and clear refresh cookie |
| `POST` | `/auth/reset-password` | Authenticated user (Bearer JWT) | `204` | Change current authenticated user's password |
| `GET` | `/auth/users` | `auth.users.list` | `200` | List all user identities |
| `POST` | `/auth/verify-email` | None | `200` | Verify email address using 6-digit OTP |
| `POST` | `/auth/resend-otp` | None | `200` | Resend email verification OTP (idempotent / non-enumerating) |
| `POST` | `/auth/password-reset/request` | None | `200` | Request a password-reset OTP via email (non-enumerating) |
| `POST` | `/auth/password-reset/confirm` | None | `200` | Reset password using email + 6-digit OTP + new password |

---

## Authentication & Sessions

### `POST /auth/register`

Register a new user account and queue an email verification OTP.

- **Permission**: `auth.users.register`
- **Request Body (`RegisterIn`)**:
  - `email` (EmailStr, required)
  - `full_name` (string, 1–100 chars, required)
  - `password` (string, 8–128 chars, required)

```json
{
  "email": "ada@example.com",
  "full_name": "Ada Lovelace",
  "password": "strong-password-123"
}
```

- **Response (`201 Created`)**:

```json
{
  "message": "Account created. Check your email for the verification code."
}
```

- **Usage**:

```bash
curl -X POST "http://127.0.0.1:8000/auth/register" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","full_name":"Ada Lovelace","password":"strong-password-123"}'
```

---

### `POST /auth/login`

Authenticate a user with email and password. Sets the `refresh_token` `HttpOnly` cookie on the response.

- **Auth**: None
- **Request Body (`LoginRequest`)**:
  - `email` (EmailStr, required)
  - `password` (string, 1–128 chars, required)

```json
{
  "email": "ada@example.com",
  "password": "strong-password-123"
}
```

- **Response (`200 OK`, `TokenOut`)**:

```json
{
  "access_token": "<jwt-access-token>",
  "token_type": "bearer",
  "expires_in": 900
}
```

- **Usage**:

```bash
curl -c cookies.txt -X POST "http://127.0.0.1:8000/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","password":"strong-password-123"}'
```

---

### `POST /auth/refresh`

Refresh the access token using the `refresh_token` cookie. Rotates the refresh cookie in the response.

- **Auth**: Cookie `refresh_token` (required)
- **Response (`200 OK`, `TokenOut`)**:

```json
{
  "access_token": "<new-jwt-access-token>",
  "token_type": "bearer",
  "expires_in": 900
}
```

- **Usage**:

```bash
curl -b cookies.txt -c cookies.txt -X POST "http://127.0.0.1:8000/auth/refresh"
```

---

### `POST /auth/logout`

End the current session, including any token already renewed from it, and clear the `refresh_token` cookie.

- **Auth**: Cookie `refresh_token` (optional)
- **Response**: `204 No Content`
- **Usage**:

```bash
curl -b cookies.txt -c cookies.txt -X POST "http://127.0.0.1:8000/auth/logout"
```

---

### `POST /auth/reset-password`

Change the password of the currently authenticated user.

- **Auth**: Authenticated user (`Authorization: Bearer <access_token>`)
- **Request Body (`PasswordChangeRequest`)**:
  - `current_password` (string, 1–128 chars, required)
  - `new_password` (string, 8–128 chars, required)

```json
{
  "current_password": "strong-password-123",
  "new_password": "new-strong-password-456"
}
```

- **Response**: `204 No Content`
- **Usage**:

```bash
curl -X POST "http://127.0.0.1:8000/auth/reset-password" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"current_password":"strong-password-123","new_password":"new-strong-password-456"}'
```

---

## Users

### `GET /auth/users`

List all registered user identities.

- **Permission**: `auth.users.list`
- **Response (`200 OK`)**: `list[UserOut]`

```json
[
  {
    "user_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "username": "Ada Lovelace",
    "email": "ada@example.com"
  }
]
```

- **Usage**:

```bash
curl "http://127.0.0.1:8000/auth/users" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

---

## Email Verification & Password Reset (OTP)

### `POST /auth/verify-email`

Verify a user's email address with a 6-digit OTP.

- **Auth**: None
- **Request Body (`VerifyEmailIn`)**:
  - `email` (EmailStr, required)
  - `otp` (string, 6 chars, required)

```json
{
  "email": "ada@example.com",
  "otp": "123456"
}
```

- **Response (`200 OK`)**:

```json
{
  "message": "Email verified"
}
```

- **Usage**:

```bash
curl -X POST "http://127.0.0.1:8000/auth/verify-email" \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","otp":"123456"}'
```

---

### `POST /auth/resend-otp`

Resend the email verification OTP if the account exists and is not yet verified. The reply is the same for every address, and a delivery failure is only logged, so it does not reveal who has an account.

- **Auth**: None
- **Request Body (`ResendIn`)**:
  - `email` (EmailStr, required)

```json
{
  "email": "ada@example.com"
}
```

- **Response (`200 OK`)**:

```json
{
  "message": "If the account exists, a new code was sent."
}
```

- **Usage**:

```bash
curl -X POST "http://127.0.0.1:8000/auth/resend-otp" \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com"}'
```

---

### `POST /auth/password-reset/request`

Request a password-reset OTP for an active user account. The reply is the same for every address, and a delivery failure is only logged, so it does not reveal who has an account.

- **Auth**: None
- **Request Body (`ResendIn`)**:
  - `email` (EmailStr, required)

```json
{
  "email": "ada@example.com"
}
```

- **Response (`200 OK`)**:

```json
{
  "message": "If the account exists, a password reset code was sent."
}
```

- **Usage**:

```bash
curl -X POST "http://127.0.0.1:8000/auth/password-reset/request" \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com"}'
```

---

### `POST /auth/password-reset/confirm`

Confirm a password reset using the 6-digit OTP and set a new password.

- **Auth**: None
- **Request Body (`PasswordResetConfirmIn`)**:
  - `email` (EmailStr, required)
  - `otp` (string, 6 chars, required)
  - `new_password` (string, 8–128 chars, required)

```json
{
  "email": "ada@example.com",
  "otp": "654321",
  "new_password": "reset-password-789"
}
```

- **Response (`200 OK`)**:

```json
{
  "message": "Password updated"
}
```

- **Usage**:

```bash
curl -X POST "http://127.0.0.1:8000/auth/password-reset/confirm" \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","otp":"654321","new_password":"reset-password-789"}'
```
