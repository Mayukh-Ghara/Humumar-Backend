import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Literal, get_args

import jwt
from pwdlib import PasswordHash
from pwdlib.exceptions import PwdlibError
from pydantic import BaseModel, ValidationError

from app.core.config import settings

UserRole = Literal["merchant", "customer", "delivery", "zone_admin"]
TokenType = Literal["access", "refresh"]

VALID_USER_ROLES: frozenset[str] = frozenset(get_args(UserRole))

_password_hasher = PasswordHash.recommended()


class InvalidTokenError(Exception):
    """Raised when a JWT token is missing, malformed, expired, or has invalid claims."""


class TokenPayload(BaseModel):
    """Validated JWT claims payload."""

    sub: uuid.UUID
    role: UserRole
    type: TokenType
    iat: datetime
    exp: datetime
    jti: uuid.UUID


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    if not hashed_password:
        return False
    try:
        return _password_hasher.verify(plain_password, hashed_password)
    except PwdlibError:
        return False


@lru_cache(maxsize=1)
def _get_dummy_password_hash() -> str:
    """Return a cached Argon2id hash used for constant-time missing-user checks."""
    return _password_hasher.hash("dummy-timing-check-password-1")


def verify_dummy_password(plain_password: str) -> None:
    """Execute Argon2id verification against a dummy hash to mitigate timing attacks."""
    verify_password(plain_password, _get_dummy_password_hash())


def _create_token(
    *,
    subject: str | uuid.UUID,
    role: UserRole,
    token_type: TokenType,
    expires_delta: timedelta,
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(subject),
        "role": role,
        "type": token_type,
        "iat": now,
        "exp": now + expires_delta,
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_access_token(
    subject: str | uuid.UUID,
    role: UserRole,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed JWT access token for the given user ID and role."""
    delta = expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return _create_token(
        subject=subject,
        role=role,
        token_type="access",
        expires_delta=delta,
    )


def create_refresh_token(
    subject: str | uuid.UUID,
    role: UserRole,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed JWT refresh token for the given user ID and role."""
    delta = expires_delta or timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    return _create_token(
        subject=subject,
        role=role,
        token_type="refresh",
        expires_delta=delta,
    )


def decode_token(token: str, expected_type: TokenType) -> TokenPayload:
    """Decode and validate a JWT token, enforcing the pinned algorithm and expected type."""
    try:
        raw_payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            options={"require": ["sub", "role", "type", "iat", "exp", "jti"]},
        )
        payload = TokenPayload.model_validate(raw_payload)
    except (jwt.PyJWTError, ValidationError) as exc:
        raise InvalidTokenError("Invalid or expired token") from exc

    if payload.type != expected_type:
        raise InvalidTokenError("Invalid token type")

    return payload


def remaining_ttl_seconds(payload: TokenPayload) -> int:
    """Return the remaining seconds until the token expires (clamped to >= 1)."""
    now = datetime.now(UTC)
    ttl = (payload.exp - now).total_seconds()
    return max(1, int(ttl))
