from json import JSONDecodeError
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.api.deps import (
    PASSWORD_AUTH_SERVICE_MAP,
    ROLE_SERVICE_MAP,
    CurrentPrincipal,
    DBSession,
    Principal,
    RedisOTPServiceDep,
    oauth2_scheme,
    require_roles,
)
from app.core.config import settings
from app.core.security import (
    InvalidTokenError,
    UserRole,
    create_access_token,
    create_refresh_token,
    decode_token,
    remaining_ttl_seconds,
    verify_password,
)
from app.schemas.auth import (
    AuthMeResponse,
    ChangePasswordRequest,
    CustomerTokenResponse,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    OTPRequest,
    OTPRequestResponse,
    OTPVerifyRequest,
    RefreshRequest,
    TokenResponse,
)
from app.services.base_user_service import PasswordAuthUserCRUD
from app.services.customer_user_service import customer_user_service
from app.services.delivery_user_service import delivery_user_service
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import OTPRateLimitError, OTPVerificationError, get_sms_provider
from app.services.zone_admin_service import zone_admin_service

router = APIRouter(prefix="/auth", tags=["Auth"])

_LOGIN_OPENAPI_EXTRA: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": LoginRequest.model_json_schema(),
            },
            "application/x-www-form-urlencoded": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "username": {"type": "string", "format": "email"},
                        "password": {"type": "string", "format": "password"},
                    },
                    "required": ["username", "password"],
                }
            },
        },
    }
}


async def _parse_login_request(request: Request) -> LoginRequest:
    """Parse login credentials from either JSON (LoginRequest) or OAuth2 form data."""
    content_type = request.headers.get("content-type", "").lower()
    if (
        "application/x-www-form-urlencoded" in content_type
        or "multipart/form-data" in content_type
    ):
        form = await request.form()
        raw_payload: dict[str, Any] = {
            "email": form.get("username") or form.get("email"),
            "password": form.get("password"),
        }
    else:
        try:
            body = await request.json()
        except JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid JSON payload",
            ) from exc
        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Request body must be a JSON object",
            )
        raw_payload = body

    try:
        return LoginRequest.model_validate(raw_payload)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc


async def _authenticate_and_issue_tokens(
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
    service: PasswordAuthUserCRUD[Any, Any, Any],
    role: UserRole,
) -> TokenResponse:
    """Authenticate an email/password user and issue access and refresh tokens.

    Failed attempts increment the login rate-limit counter for the client IP.
    """
    credentials = await _parse_login_request(request)
    user = await service.authenticate(db, str(credentials.email), credentials.password)
    if user is None:
        client_ip = request.client.host if request.client is not None else None
        await redis_otp.record_failed_login(
            ip_address=client_ip,
            mobile=None,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return TokenResponse(
        access_token=create_access_token(user.id, role),
        refresh_token=create_refresh_token(user.id, role),
    )


@router.post(
    "/merchants/login",
    response_model=TokenResponse,
    openapi_extra=_LOGIN_OPENAPI_EXTRA,
)
async def login_merchant(
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> TokenResponse:
    """Authenticate a merchant user with email and password."""
    return await _authenticate_and_issue_tokens(
        request, db, redis_otp, merchant_user_service, "merchant"
    )


@router.post(
    "/delivery-users/login",
    response_model=TokenResponse,
    openapi_extra=_LOGIN_OPENAPI_EXTRA,
)
async def login_delivery_user(
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> TokenResponse:
    """Authenticate a delivery user with email and password."""
    return await _authenticate_and_issue_tokens(
        request, db, redis_otp, delivery_user_service, "delivery"
    )


@router.post(
    "/zone-admins/login",
    response_model=TokenResponse,
    openapi_extra=_LOGIN_OPENAPI_EXTRA,
)
async def login_zone_admin(
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> TokenResponse:
    """Authenticate a zone admin with email and password."""
    return await _authenticate_and_issue_tokens(
        request, db, redis_otp, zone_admin_service, "zone_admin"
    )


@router.post("/customers/otp/request", response_model=OTPRequestResponse)
async def request_customer_otp(
    payload: OTPRequest,
    request: Request,
    redis_otp: RedisOTPServiceDep,
) -> OTPRequestResponse:
    """Request a passwordless 6-digit login OTP for a customer mobile number.

    The OTP is stored in Redis (not PostgreSQL) and rate limits are enforced
    atomically via Redis counters.
    """
    client_ip = request.client.host if request.client is not None else None
    sms_provider = get_sms_provider()

    try:
        await redis_otp.request_login_otp(
            mobile=payload.mobile,
            ip_address=client_ip,
            sms_provider=sms_provider,
        )
    except OTPRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=exc.detail,
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc

    return OTPRequestResponse(
        message="If the mobile number is eligible, an OTP has been sent.",
        expires_in=settings.OTP_EXPIRE_MINUTES * 60,
        resend_after=settings.OTP_RESEND_COOLDOWN_SECONDS,
    )


@router.post("/customers/otp/verify", response_model=CustomerTokenResponse)
async def verify_customer_otp(
    payload: OTPVerifyRequest,
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> CustomerTokenResponse:
    """Verify a customer OTP and issue JWT access and refresh tokens.

    Failed attempts increment the login rate-limit counters for the client IP
    and mobile number; a successful verification clears them.
    """
    invalid_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired OTP",
        headers={"WWW-Authenticate": "Bearer"},
    )
    client_ip = request.client.host if request.client is not None else None

    try:
        await redis_otp.verify_login_otp(mobile=payload.mobile, code=payload.otp)
    except OTPVerificationError as exc:
        await redis_otp.record_failed_login(
            ip_address=client_ip,
            mobile=payload.mobile,
        )
        raise invalid_exc from exc

    # Successful verification: clear any prior failed-login counters.
    await redis_otp.clear_login_attempts(
        ip_address=client_ip,
        mobile=payload.mobile,
    )

    customer, is_new_user = await customer_user_service.get_or_create_verified_by_mobile(
        db,
        payload.mobile,
    )
    if not customer.active:
        raise invalid_exc

    return CustomerTokenResponse(
        access_token=create_access_token(customer.id, "customer"),
        refresh_token=create_refresh_token(customer.id, "customer"),
        is_new_user=is_new_user,
        profile_completed=customer.profile_completed,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_tokens(
    payload: RefreshRequest,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> TokenResponse:
    """Validate a refresh token, revoke it (rotation), and issue a fresh pair.

    The presented refresh token is checked against the Redis blocklist first.
    If it has already been revoked (e.g. reused after rotation or revoked on
    logout), the request is rejected. On success, the old refresh JTI is
    blocklisted so it cannot be reused, and a new access/refresh pair is issued.
    """
    auth_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        token_payload = decode_token(payload.refresh_token, expected_type="refresh")
    except InvalidTokenError as exc:
        raise auth_exc from exc

    # Reject if this refresh token has already been revoked (rotation/logout).
    if await redis_otp.is_token_blocklisted(jti=str(token_payload.jti)):
        raise auth_exc

    service = ROLE_SERVICE_MAP.get(token_payload.role)
    if service is None:
        raise auth_exc

    user = await service.get_by_id(db, token_payload.sub)
    if user is None or not user.active:
        raise auth_exc

    # Rotate: revoke the presented refresh token so it cannot be used again.
    ttl = remaining_ttl_seconds(token_payload)
    await redis_otp.block_token(jti=str(token_payload.jti), ttl_seconds=ttl)

    return TokenResponse(
        access_token=create_access_token(user.id, token_payload.role),
        refresh_token=create_refresh_token(user.id, token_payload.role),
    )


@router.post("/logout", response_model=MessageResponse)
async def logout(
    principal: CurrentPrincipal,
    token: Annotated[str, Depends(oauth2_scheme)],
    redis_otp: RedisOTPServiceDep,
    payload: Annotated[LogoutRequest | None, Body()] = None,
) -> MessageResponse:
    """Revoke the current access token (and optional refresh token) by adding
    their JTIs to the Redis blocklist.

    The blocklisted JTI expires automatically when the token would have expired.
    If a ``refresh_token`` is supplied in the body, its JTI is blocklisted too,
    fully ending the session.
    """
    try:
        access_payload = decode_token(token, expected_type="access")
    except InvalidTokenError:
        # Token is already invalid; nothing to blocklist.
        return MessageResponse(message="Logged out successfully")

    ttl = remaining_ttl_seconds(access_payload)
    await redis_otp.block_token(jti=str(access_payload.jti), ttl_seconds=ttl)

    # Optionally revoke the refresh token as well to fully end the session.
    if payload is not None and payload.refresh_token:
        try:
            refresh_payload = decode_token(
                payload.refresh_token, expected_type="refresh"
            )
            refresh_ttl = remaining_ttl_seconds(refresh_payload)
            await redis_otp.block_token(
                jti=str(refresh_payload.jti), ttl_seconds=refresh_ttl
            )
        except InvalidTokenError:
            # Refresh token already invalid; nothing to blocklist.
            pass

    return MessageResponse(message="Logged out successfully")


@router.post("/change-password", response_model=MessageResponse)
async def change_password(
    payload: ChangePasswordRequest,
    principal: Annotated[Principal, Depends(require_roles("merchant", "delivery", "zone_admin"))],
    db: DBSession,
) -> MessageResponse:
    """Change the password for an authenticated merchant, delivery user, or zone admin."""
    if principal.user.password_hash is None or not verify_password(
        payload.current_password,
        principal.user.password_hash,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    service = PASSWORD_AUTH_SERVICE_MAP[principal.role]
    await service.update_password(db, principal.user, payload.new_password)
    return MessageResponse(message="Password updated successfully")


@router.get("/me", response_model=AuthMeResponse)
async def read_current_principal(principal: CurrentPrincipal) -> AuthMeResponse:
    """Return the authenticated principal's profile and role."""
    user = principal.user
    return AuthMeResponse(
        id=user.id,
        role=principal.role,
        fullname=user.fullname,
        email=user.email,
        mobile=user.mobile,
        properties=user.properties,
        active=user.active,
        email_verified_status=user.email_verified_status,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )
