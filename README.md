# Humumar-Backend

Async backend API built with **FastAPI**, **SQLAlchemy (async)**, **Alembic**, and **PostgreSQL**.

## Tech Stack

- **Python**: `>=3.12` (managed with `uv`)
- **Web Framework**: FastAPI
- **Database**: PostgreSQL 17 (`asyncpg` + SQLAlchemy 2.x)
- **Migrations**: Alembic
- **Auth & Security**: JWT (`pyjwt`), Argon2 password hashing (`pwdlib[argon2]`), HMAC-based OTP for customers, `phonenumbers` validation
- **Tooling**: `pytest` / `pytest-asyncio`, `ruff`, `mypy`

## Authentication Overview

- **Merchants, Delivery Users, and Zone Admins**: Email & password authentication (`OAuth2PasswordBearer` + JWT access tokens and rotating, PostgreSQL-backed opaque refresh tokens).
- **Refresh sessions**: Stored hashed in `user_login_session` (one row per user/device), single-use with reuse detection, revocation on logout/password change, and automatic cleanup after expiry.
- **Customers**: Passwordless mobile OTP authentication via:
  - `POST /api/v1/auth/customers/otp/request`
  - `POST /api/v1/auth/customers/otp/verify`

## Local Setup

### 1. Start PostgreSQL

```bash
docker compose up -d
```

### 2. Configure Environment

Copy `.env.example` to `.env` and update `DATABASE_URL`, `SECRET_KEY`, and `OTP_HMAC_SECRET`:

```bash
cp .env.example .env
```

### 3. Install Dependencies

```bash
uv sync
```

### 4. Run Database Migrations

```bash
uv run alembic upgrade head
```

### 5. Run the Development Server

```bash
uv run fastapi dev app/main.py
```

## Useful Endpoints

- **Swagger UI**: `/docs` (disabled in production)
- **ReDoc**: `/redoc` (disabled in production)
- **Liveness**: `/healthz`
- **Readiness**: `/readyz`

## Development & Testing

```bash
# Run tests
uv run pytest

# Lint
uv run ruff check .

# Type-check
uv run mypy app
```
