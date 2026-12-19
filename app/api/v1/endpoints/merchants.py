import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.deps import (
    CaptchaVerifierDep,
    DBSession,
    MerchantRegRedisDep,
    require_roles,
    require_self_or_zone_admin,
)
from app.api.v1.endpoints.auth import issue_token_pair
from app.core.config import settings
from app.core.exceptions import BusinessError
from app.schemas.merchant_registration import (
    MerchantRegisterRequest,
    MerchantRegisterResponse,
    MobileAvailabilityRequest,
    MobileAvailabilityResponse,
    RegistrationOtpRequest,
    RegistrationOtpRequestResponse,
    RegistrationOtpVerifyRequest,
    RegistrationOtpVerifyResponse,
    ShopResponse,
)
from app.schemas.merchant_user import (
    MerchantUserResponse,
    MerchantUserUpdate,
)
from app.services.base_user_service import ConflictError
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import get_merchant_otp_sender

router = APIRouter(prefix="/merchants", tags=["merchants"])


@router.post(
    "/registration/mobile-availability",
    response_model=MobileAvailabilityResponse,
)
async def check_merchant_mobile_availability(
    payload: MobileAvailabilityRequest,
    request: Request,
    db: DBSession,
    reg_redis: MerchantRegRedisDep,
) -> MobileAvailabilityResponse:
    """Check whether a +91 mobile number is available for merchant registration."""
    client_ip = request.client.host if request.client is not None else None
    await reg_redis.check_availability_ip_limit(client_ip)
    existing = await merchant_user_service.get_by_mobile(db, payload.mobile)
    return MobileAvailabilityResponse(available=existing is None)


@router.post(
    "/registration/otp/request",
    response_model=RegistrationOtpRequestResponse,
)
async def request_merchant_registration_otp(
    payload: RegistrationOtpRequest,
    request: Request,
    db: DBSession,
    reg_redis: MerchantRegRedisDep,
    captcha: CaptchaVerifierDep,
) -> RegistrationOtpRequestResponse:
    """Verify CAPTCHA, ensure mobile is unregistered, and send a registration SMS OTP."""
    client_ip = request.client.host if request.client is not None else None
    await captcha.verify(payload.captcha_token, remote_ip=client_ip)

    existing = await merchant_user_service.get_by_mobile(db, payload.mobile)
    if existing is not None:
        raise BusinessError(
            status_code=status.HTTP_409_CONFLICT,
            code="MOBILE_ALREADY_REGISTERED",
            detail="Mobile number is already registered",
        )

    sender = get_merchant_otp_sender()
    await reg_redis.request_registration_otp(
        mobile=payload.mobile,
        ip_address=client_ip,
        sender=sender,
    )
    return RegistrationOtpRequestResponse(
        expires_in=settings.MERCHANT_REG_OTP_TTL_SECONDS,
        resend_after=settings.MERCHANT_REG_OTP_RESEND_COOLDOWN_SECONDS,
    )


@router.post(
    "/registration/otp/verify",
    response_model=RegistrationOtpVerifyResponse,
)
async def verify_merchant_registration_otp(
    payload: RegistrationOtpVerifyRequest,
    reg_redis: MerchantRegRedisDep,
) -> RegistrationOtpVerifyResponse:
    """Verify a merchant registration OTP and issue a short-lived ``mobile_proof_token``."""
    proof_token = await reg_redis.verify_registration_otp_and_issue_proof(
        mobile=payload.mobile,
        code=payload.otp,
    )
    return RegistrationOtpVerifyResponse(
        mobile_proof_token=proof_token,
        expires_in=settings.MERCHANT_REG_PROOF_TTL_SECONDS,
    )


@router.post(
    "/register",
    response_model=MerchantRegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_merchant(
    payload: MerchantRegisterRequest,
    request: Request,
    db: DBSession,
    reg_redis: MerchantRegRedisDep,
) -> MerchantRegisterResponse:
    """Complete merchant registration using a verified ``mobile_proof_token``.

    Creates ``merchant_user`` (``mobile_verified_status=true``), ``address``, and
    ``shop`` atomically in one transaction, then issues access and refresh tokens.
    """
    client_ip = request.client.host if request.client is not None else None
    await reg_redis.check_register_ip_limit(client_ip)

    image_urls = [
        url
        for url in (payload.shop.logo_url, payload.shop.image_url)
        if url is not None
    ]
    token_hash = await reg_redis.verify_proof_for_registration(
        raw_token=payload.mobile_proof_token,
        expected_mobile=payload.personal.mobile,
        image_urls=image_urls,
    )

    merchant, shop = await merchant_user_service.register_with_shop(db, payload)
    await reg_redis.consume_proof_token(
        token_hash=token_hash,
        mobile=payload.personal.mobile,
    )

    tokens = await issue_token_pair(
        request=request,
        db=db,
        user_id=merchant.id,
        role="merchant",
        device_key=payload.device_key,
        remember_me=payload.remember_me,
    )
    return MerchantRegisterResponse(
        merchant=MerchantUserResponse.model_validate(merchant),
        shop=ShopResponse.model_validate(shop),
        tokens=tokens,
    )


@router.get(
    "",
    response_model=list[MerchantUserResponse],
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def list_merchants(
    db: DBSession,
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
) -> list[MerchantUserResponse]:
    """List merchant users with skip/limit pagination."""
    merchants = await merchant_user_service.get_multi(db, skip=skip, limit=limit)
    return [MerchantUserResponse.model_validate(merchant) for merchant in merchants]


@router.get(
    "/{id}",
    response_model=MerchantUserResponse,
    dependencies=[Depends(require_self_or_zone_admin("merchant"))],
)
async def get_merchant(id: uuid.UUID, db: DBSession) -> MerchantUserResponse:
    """Fetch a single merchant user by ID."""
    merchant = await merchant_user_service.get_by_id(db, id)
    if merchant is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant user not found",
        )
    return MerchantUserResponse.model_validate(merchant)


@router.patch(
    "/{id}",
    response_model=MerchantUserResponse,
    dependencies=[Depends(require_self_or_zone_admin("merchant"))],
)
async def update_merchant(
    id: uuid.UUID,
    payload: MerchantUserUpdate,
    db: DBSession,
) -> MerchantUserResponse:
    """Partially update an existing merchant user."""
    merchant = await merchant_user_service.get_by_id(db, id)
    if merchant is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant user not found",
        )
    try:
        updated = await merchant_user_service.update(db, merchant, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return MerchantUserResponse.model_validate(updated)


@router.delete(
    "/{id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def delete_merchant(id: uuid.UUID, db: DBSession) -> None:
    """Delete a merchant user by ID."""
    deleted = await merchant_user_service.delete(db, id)
    if deleted is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant user not found",
        )