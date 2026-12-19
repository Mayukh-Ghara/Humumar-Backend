import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.redis import get_redis
from app.core.security import InvalidTokenError, UserRole, decode_token
from app.db.session import get_db
from app.models.base_user import BaseUser
from app.services.base_user_service import BaseUserCRUD, PasswordAuthUserCRUD
from app.services.captcha import CaptchaVerifier, get_captcha_verifier
from app.services.customer_user_service import customer_user_service
from app.services.delivery_user_service import delivery_user_service
from app.services.merchant_registration_service import MerchantRegistrationRedisService
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import RedisOTPService
from app.services.storage import StorageBackend, get_storage
from app.services.zone_admin_service import zone_admin_service

DBSession = Annotated[AsyncSession, Depends(get_db)]
RedisSession = Annotated[Redis, Depends(get_redis)]

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/v1/auth/zone-admins/login",
    description=(
        "Email/password login for delivery users and zone admins; email or mobile "
        "(password or OTP) login for merchants via `/api/v1/auth/merchants/login` "
        "and `/api/v1/auth/merchants/otp/*`. Customers must authenticate passwordlessly "
        "via POST /api/v1/auth/customers/otp/request and /api/v1/auth/customers/otp/verify."
    ),
)

ROLE_SERVICE_MAP: dict[UserRole, BaseUserCRUD[Any, Any, Any]] = {
    "merchant": merchant_user_service,
    "customer": customer_user_service,
    "delivery": delivery_user_service,
    "zone_admin": zone_admin_service,
}

PASSWORD_AUTH_SERVICE_MAP: dict[str, PasswordAuthUserCRUD[Any, Any, Any]] = {
    "merchant": merchant_user_service,
    "delivery": delivery_user_service,
    "zone_admin": zone_admin_service,
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated user principal resolved from a validated JWT access token."""

    id: uuid.UUID
    role: UserRole
    user: BaseUser


def _credentials_exception() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_redis_otp_service(
    redis: RedisSession,
) -> RedisOTPService:
    """Dependency providing a Redis-backed OTP service instance."""
    return RedisOTPService(redis)


RedisOTPServiceDep = Annotated[RedisOTPService, Depends(get_redis_otp_service)]


async def get_merchant_reg_redis_service(
    redis: RedisSession,
) -> MerchantRegistrationRedisService:
    """Dependency providing the merchant registration Redis service."""
    return MerchantRegistrationRedisService(redis)


MerchantRegRedisDep = Annotated[
    MerchantRegistrationRedisService,
    Depends(get_merchant_reg_redis_service),
]


def get_captcha_verifier_dep() -> CaptchaVerifier:
    """Dependency providing the configured CAPTCHA verifier."""
    return get_captcha_verifier()


CaptchaVerifierDep = Annotated[CaptchaVerifier, Depends(get_captcha_verifier_dep)]


def get_storage_dep() -> StorageBackend:
    """Dependency providing the configured shop image storage backend."""
    return get_storage()


StorageDep = Annotated[StorageBackend, Depends(get_storage_dep)]


async def get_current_principal(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> Principal:
    """Validate the Bearer access token and load the corresponding active user.

    Also rejects tokens whose JTI is present in the Redis blocklist (logout/revocation).
    """
    try:
        payload = decode_token(token, expected_type="access")
    except InvalidTokenError as exc:
        raise _credentials_exception() from exc

    if settings.JWT_BLOCKLIST_ENABLED and await redis_otp.is_token_blocklisted(
        jti=str(payload.jti)
    ):
        raise _credentials_exception()

    service = ROLE_SERVICE_MAP.get(payload.role)
    if service is None:
        raise _credentials_exception()

    user = await service.get_by_id(db, payload.sub)
    if user is None or not user.active:
        raise _credentials_exception()

    return Principal(id=user.id, role=payload.role, user=user)


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]


def require_roles(*roles: UserRole) -> Callable[[CurrentPrincipal], Principal]:
    """Dependency factory requiring the authenticated principal to hold an allowed role."""
    allowed = frozenset(roles)

    def _role_checker(principal: CurrentPrincipal) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return principal

    return _role_checker


def require_self_or_zone_admin(
    target_role: UserRole,
) -> Callable[[uuid.UUID, CurrentPrincipal], Principal]:
    """Allow zone_admin or the authenticated user whose ID and role match the target."""

    def _checker(id: uuid.UUID, principal: CurrentPrincipal) -> Principal:
        if principal.role == "zone_admin":
            return principal
        if principal.role == target_role and principal.id == id:
            return principal
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )

    return _checker
