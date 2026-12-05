from json import JSONDecodeError
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.api.deps import (
    PASSWORD_AUTH_SERVICE_MAP,
    ROLE_SERVICE_MAP,
    CurrentPrincipal,
    DBSession,
    Principal,
    require_roles,
)
from app.core.config import settings
from app.core.security import (
    InvalidTokenError,
    UserRole,
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)
from app.schemas.auth import (
    AuthMeResponse,
    ChangePasswordRequest,
    CustomerTokenResponse,
    LoginRequest,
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
from app.services.otp import (
    OTPRateLimitError,
    OTPVerificationError,
    SMSProvider,
    get_sms_provider,
    request_login_otp,
    verify_login_otp,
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
    service: PasswordAuthUserCRUD[Any, Any, Any],
    role: UserRole,
) -> TokenResponse:
    """Authenticate an email/password user and issue access and refresh tokens."""
    credentials = await _parse_login_request(request)
    user = await service.authenticate(db, str(credentials.email), credentials.password)
    if user is None:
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
async def login_merchant(request: Request, db: DBSession) -> TokenResponse:
    """Authenticate a merchant user with email and password."""
    return await _authenticate_and_issue_tokens(request, db, merchant_user_service, "merchant")


@router.post(
    "/delivery-users/login",
    response_model=TokenResponse,
    openapi_extra=_LOGIN_OPENAPI_EXTRA,
)
async def login_delivery_user(request: Request, db: DBSession) -> TokenResponse:
    """Authenticate a delivery user with email and password."""
    return await _authenticate_and_issue_tokens(request, db, delivery_user_service, "delivery")


@router.post(
    "/zone-admins/login",
    response_model=TokenResponse,
    openapi_extra=_LOGIN_OPENAPI_EXTRA,
)
async def login_zone_admin(request: Request, db: DBSession) -> TokenResponse:
    """Authenticate a zone admin with email and password."""
    return await _authenticate_and_issue_tokens(request, db, zone_admin_service, "zone_admin")


def get_sms_provider_dep() -> SMSProvider:
    """Dependency providing the configured SMSProvider instance."""
    return get_sms_provider()


@router.post("/customers/otp/request", response_model=OTPRequestResponse)
async def request_customer_otp(
    payload: OTPRequest,
    request: Request,
    db: DBSession,
    sms_provider: Annotated[SMSProvider, Depends(get_sms_provider_dep)],
) -> OTPRequestResponse:
    """Request a passwordless 6-digit login OTP for a customer mobile number."""
    existing = await customer_user_service.get_by_mobile(db, payload.mobile)
    send_sms = existing is None or existing.active
    client_ip = request.client.host if request.client is not None else None

    try:
        await request_login_otp(
            db,
            mobile=payload.mobile,
            ip_address=client_ip,
            sms_provider=sms_provider,
            send_sms=send_sms,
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
    db: DBSession,
) -> CustomerTokenResponse:
    """Verify a customer OTP and issue JWT access and refresh tokens."""
    invalid_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired OTP",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        await verify_login_otp(db, mobile=payload.mobile, code=payload.otp)
    except OTPVerificationError as exc:
        raise invalid_exc from exc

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
async def refresh_tokens(payload: RefreshRequest, db: DBSession) -> TokenResponse:
    """Validate a refresh token and issue a fresh access and refresh token pair."""
    auth_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        token_payload = decode_token(payload.refresh_token, expected_type="refresh")
    except InvalidTokenError as exc:
        raise auth_exc from exc

    service = ROLE_SERVICE_MAP.get(token_payload.role)
    if service is None:
        raise auth_exc

    user = await service.get_by_id(db, token_payload.sub)
    if user is None or not user.active:
        raise auth_exc

    return TokenResponse(
        access_token=create_access_token(user.id, token_payload.role),
        refresh_token=create_refresh_token(user.id, token_payload.role),
    )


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
