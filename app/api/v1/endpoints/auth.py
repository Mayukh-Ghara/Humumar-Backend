import uuid
from json import JSONDecodeError
from typing import Annotated, Any, cast

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ValidationError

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
from app.core.phone import resolve_identifier
from app.core.security import (
    InvalidTokenError,
    UserRole,
    create_access_token,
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
    MerchantLoginRequest,
    MessageResponse,
    OTPRequest,
    OtpRequest,
    OTPRequestResponse,
    OTPVerifyRequest,
    OtpVerifyRequest,
    RefreshRequest,
    TokenResponse,
)
from app.services.base_user_service import PasswordAuthUserCRUD
from app.services.customer_user_service import customer_user_service
from app.services.delivery_user_service import delivery_user_service
from app.services.login_session_service import (
    InvalidRefreshTokenError,
    login_session_service,
)
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import (
    OTPRateLimitError,
    OTPVerificationError,
    get_merchant_otp_sender,
    get_sms_provider,
)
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


_MERCHANT_LOGIN_OPENAPI_EXTRA: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": MerchantLoginRequest.model_json_schema(),
            },
            "application/x-www-form-urlencoded": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "username": {
                            "type": "string",
                            "description": "Email address or mobile number",
                        },
                        "identifier": {
                            "type": "string",
                            "description": "Email address or mobile number (preferred)",
                        },
                        "password": {"type": "string", "format": "password"},
                        "device_key": {"type": "string"},
                        "remember_me": {"type": "boolean", "default": False},
                    },
                    "required": ["password"],
                }
            },
        },
    }
}


async def _extract_login_form_or_json(
    request: Request,
    *,
    form_mapper: Any,
) -> dict[str, Any]:
    """Read login payload from either JSON or OAuth2 form data."""
    content_type = request.headers.get("content-type", "").lower()
    if (
        "application/x-www-form-urlencoded" in content_type
        or "multipart/form-data" in content_type
    ):
        form = await request.form()
        return cast(dict[str, Any], form_mapper(form))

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
    return body


def _validate_request_model[ModelT: BaseModel](schema: type[ModelT], raw: dict[str, Any]) -> ModelT:
    try:
        return schema.model_validate(raw)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from exc


async def _parse_login_request(request: Request) -> LoginRequest:
    """Parse login credentials from either JSON (LoginRequest) or OAuth2 form data."""
    raw_payload = await _extract_login_form_or_json(
        request,
        form_mapper=lambda form: {
            "email": form.get("username") or form.get("email"),
            "password": form.get("password"),
            "device_key": form.get("device_key") or None,
        },
    )
    return _validate_request_model(LoginRequest, raw_payload)


async def _parse_merchant_login_request(request: Request) -> MerchantLoginRequest:
    """Parse merchant login credentials (identifier/email/username) from JSON or form data."""

    def _map_form(form: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "identifier": form.get("identifier") or form.get("username") or form.get("email"),
            "password": form.get("password"),
            "device_key": form.get("device_key") or None,
        }
        if "remember_me" in form:
            payload["remember_me"] = form.get("remember_me")
        return payload

    raw_payload = await _extract_login_form_or_json(request, form_mapper=_map_form)
    return _validate_request_model(MerchantLoginRequest, raw_payload)


async def issue_token_pair(
    *,
    request: Request,
    db: DBSession,
    user_id: uuid.UUID,
    role: UserRole,
    device_key: str | None = None,
    remember_me: bool = True,
) -> TokenResponse:
    """Create a PostgreSQL login session and issue access + refresh tokens."""
    session, refresh_token = await login_session_service.create_session(
        db,
        user_id=user_id,
        role=role,
        device_key=device_key,
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client is not None else None,
        remember_me=remember_me,
    )
    return TokenResponse(
        access_token=create_access_token(user_id, role, session_id=session.id),
        refresh_token=refresh_token,
    )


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
    return await issue_token_pair(
        request=request,
        db=db,
        user_id=user.id,
        role=role,
        device_key=credentials.device_key,
        remember_me=True,
    )


@router.post(
    "/merchants/login",
    response_model=TokenResponse,
    openapi_extra=_MERCHANT_LOGIN_OPENAPI_EXTRA,
)
async def login_merchant(
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> TokenResponse:
    """Authenticate a merchant using email or mobile number and password.

    Supports ``remember_me`` (short vs long refresh-token expiry) and enforces
    per-IP and per-identifier lockout after repeated failed attempts.
    """
    credentials = await _parse_merchant_login_request(request)
    client_ip = request.client.host if request.client is not None else None

    try:
        await redis_otp.check_login_rate_limit(
            ip_address=client_ip,
            identifier=credentials.identifier,
        )
    except OTPRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=exc.detail,
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc

    user = await merchant_user_service.authenticate(
        db,
        credentials.identifier,
        credentials.password,
    )
    if user is None:
        await redis_otp.record_failed_login(
            ip_address=client_ip,
            identifier=credentials.identifier,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    await redis_otp.clear_login_attempts(
        ip_address=client_ip,
        identifier=credentials.identifier,
    )
    return await issue_token_pair(
        request=request,
        db=db,
        user_id=user.id,
        role="merchant",
        device_key=credentials.device_key,
        remember_me=credentials.remember_me,
    )


@router.post("/merchants/otp/request", response_model=OTPRequestResponse)
async def request_merchant_otp(
    payload: OtpRequest,
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> OTPRequestResponse:
    """Request a 6-digit login OTP for a merchant via email or mobile number.

    Always returns the same generic response regardless of whether an account
    exists to prevent account enumeration.
    """
    client_ip = request.client.host if request.client is not None else None
    channel, normalized_identifier = resolve_identifier(payload.identifier)

    try:
        await redis_otp.enforce_merchant_otp_rate_limits(
            identifier=normalized_identifier,
            ip_address=client_ip,
        )
    except OTPRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=exc.detail,
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc

    if channel == "email":
        merchant = await merchant_user_service.get_by_email(db, normalized_identifier)
    else:
        merchant = await merchant_user_service.get_by_mobile(db, normalized_identifier)

    if merchant is not None and merchant.active:
        sender = get_merchant_otp_sender()
        await redis_otp.issue_merchant_otp(
            user_id=merchant.id,
            channel=channel,
            recipient=normalized_identifier,
            sender=sender,
        )

    return OTPRequestResponse(
        message="If an account exists, an OTP has been sent",
        expires_in=settings.MERCHANT_OTP_TTL_SECONDS,
        resend_after=settings.MERCHANT_OTP_RESEND_COOLDOWN_SECONDS,
    )


@router.post("/merchants/otp/verify", response_model=TokenResponse)
async def verify_merchant_otp(
    payload: OtpVerifyRequest,
    request: Request,
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> TokenResponse:
    """Verify a merchant login OTP (email or mobile) and issue access + refresh tokens.

    Marks ``email_verified_status=True`` when verified via an email OTP.
    """
    invalid_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired OTP",
        headers={"WWW-Authenticate": "Bearer"},
    )
    channel, normalized_identifier = resolve_identifier(payload.identifier)

    if channel == "email":
        merchant = await merchant_user_service.get_by_email(db, normalized_identifier)
    else:
        merchant = await merchant_user_service.get_by_mobile(db, normalized_identifier)

    if merchant is None or not merchant.active:
        raise invalid_exc

    try:
        await redis_otp.verify_merchant_otp(
            user_id=merchant.id,
            channel=channel,
            code=payload.otp,
        )
    except OTPVerificationError as exc:
        raise invalid_exc from exc

    if not merchant.active:
        raise invalid_exc

    if channel == "email" and not merchant.email_verified_status:
        merchant.email_verified_status = True
        await db.commit()
        await db.refresh(merchant)

    return await issue_token_pair(
        request=request,
        db=db,
        user_id=merchant.id,
        role="merchant",
        device_key=payload.device_key,
        remember_me=payload.remember_me,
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

    session, refresh_token = await login_session_service.create_session(
        db,
        user_id=customer.id,
        role="customer",
        device_key=payload.device_key,
        user_agent=request.headers.get("user-agent"),
        ip_address=client_ip,
    )
    return CustomerTokenResponse(
        access_token=create_access_token(customer.id, "customer", session_id=session.id),
        refresh_token=refresh_token,
        is_new_user=is_new_user,
        profile_completed=customer.profile_completed,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    db: DBSession,
) -> TokenResponse:
    """Validate a refresh token, rotate it, and issue a fresh pair.

    Refresh tokens are opaque and stored (hashed) in PostgreSQL. Presenting a
    token that has already been rotated is treated as reuse: the session is
    revoked and the request rejected. On success the stored token hash is
    rotated in place and a new JWT access token plus opaque refresh token are
    issued.
    """
    auth_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        session_row = await login_session_service.get_session_for_refresh(
            db,
            raw_token=payload.refresh_token,
        )
    except InvalidRefreshTokenError as exc:
        raise auth_exc from exc

    role = cast(UserRole, session_row.role)
    service = ROLE_SERVICE_MAP.get(role)
    if service is None:
        raise auth_exc

    user = await service.get_by_id(db, session_row.user_id)
    if user is None or not user.active:
        raise auth_exc

    client_ip = request.client.host if request.client is not None else None
    try:
        session_row, new_refresh_token = await login_session_service.rotate(
            db,
            session_row,
            presented_raw_token=payload.refresh_token,
            user_agent=request.headers.get("user-agent"),
            ip_address=client_ip,
        )
    except InvalidRefreshTokenError as exc:
        raise auth_exc from exc

    return TokenResponse(
        access_token=create_access_token(user.id, role, session_id=session_row.id),
        refresh_token=new_refresh_token,
    )


@router.post("/logout", response_model=MessageResponse)
async def logout(
    principal: CurrentPrincipal,
    token: Annotated[str, Depends(oauth2_scheme)],
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
    payload: Annotated[LogoutRequest | None, Body()] = None,
) -> MessageResponse:
    """Revoke the current access token and its login session.

    The access token's JTI is added to the Redis blocklist with a TTL matching
    its remaining life. The PostgreSQL session referenced by the access token's
    ``sid`` claim is revoked as well, ending refresh for the device; if the
    token has no ``sid``, a ``refresh_token`` in the body is used to locate the
    session instead.
    """
    try:
        access_payload = decode_token(token, expected_type="access")
    except InvalidTokenError:
        # Token is already invalid; nothing to blocklist.
        return MessageResponse(message="Logged out successfully")

    ttl = remaining_ttl_seconds(access_payload)
    await redis_otp.block_token(jti=str(access_payload.jti), ttl_seconds=ttl)

    if access_payload.sid is not None:
        await login_session_service.revoke_by_id(
            db,
            access_payload.sid,
            reason="logout",
        )
    elif payload is not None and payload.refresh_token:
        await login_session_service.revoke_by_token(
            db,
            payload.refresh_token,
            reason="logout",
        )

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
    await login_session_service.revoke_all_for_user(
        db,
        principal.user.id,
        role=principal.role,
        reason="password_change",
    )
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
