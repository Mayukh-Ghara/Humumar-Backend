import uuid
from typing import Annotated, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.deps import DBSession, Principal, RedisOTPServiceDep, require_roles
from app.core.config import settings
from app.models.customer_user import CustomerUser
from app.schemas.auth import OTPRequestResponse
from app.schemas.customer_user import (
    CustomerDeleteRequest,
    CustomerProfileUpdate,
    CustomerUserCreate,
    CustomerUserResponse,
    CustomerUserUpdate,
)
from app.services.base_user_service import ConflictError
from app.services.customer_user_service import customer_user_service
from app.services.login_session_service import login_session_service
from app.services.otp import OTPRateLimitError, OTPVerificationError, get_sms_provider

router = APIRouter(prefix="/customers", tags=["customers"])


@router.get("/me", response_model=CustomerUserResponse)
async def get_my_profile(
    principal: Annotated[Principal, Depends(require_roles("customer"))],
) -> CustomerUserResponse:
    """Return the authenticated customer's own profile."""
    customer = cast(CustomerUser, principal.user)
    return CustomerUserResponse.model_validate(customer)


@router.patch("/me/profile", response_model=CustomerUserResponse)
async def update_my_profile(
    payload: CustomerProfileUpdate,
    principal: Annotated[Principal, Depends(require_roles("customer"))],
    db: DBSession,
) -> CustomerUserResponse:
    """Complete or partially update the authenticated customer's own profile."""
    customer = cast(CustomerUser, principal.user)
    try:
        updated = await customer_user_service.update_profile(db, customer, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return CustomerUserResponse.model_validate(updated)


@router.post("/me/delete/otp", response_model=OTPRequestResponse)
async def request_my_delete_otp(
    request: Request,
    principal: Annotated[Principal, Depends(require_roles("customer"))],
    redis_otp: RedisOTPServiceDep,
) -> OTPRequestResponse:
    """Send a 6-digit OTP to verify permanent deletion of the customer's own account."""
    customer = cast(CustomerUser, principal.user)
    if customer.mobile is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Customer account does not have a registered mobile number",
        )

    client_ip = request.client.host if request.client is not None else None
    sms_provider = get_sms_provider()
    try:
        await redis_otp.request_delete_otp(
            mobile=customer.mobile,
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
        message="Account deletion OTP sent to your registered mobile number.",
        expires_in=settings.OTP_EXPIRE_MINUTES * 60,
        resend_after=settings.OTP_RESEND_COOLDOWN_SECONDS,
    )


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_my_account(
    payload: CustomerDeleteRequest,
    principal: Annotated[Principal, Depends(require_roles("customer"))],
    db: DBSession,
    redis_otp: RedisOTPServiceDep,
) -> None:
    """Verify the deletion OTP and permanently delete the authenticated customer's account."""
    customer = cast(CustomerUser, principal.user)
    if customer.mobile is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Customer account does not have a registered mobile number",
        )

    try:
        await redis_otp.verify_delete_otp(mobile=customer.mobile, code=payload.otp)
    except OTPVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired OTP",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    deleted = await customer_user_service.delete(db, customer.id)
    if deleted is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Customer user not found",
        )
    await login_session_service.revoke_all_for_user(
        db,
        customer.id,
        role="customer",
        reason="account_deleted",
    )


@router.post(
    "",
    response_model=CustomerUserResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def create_customer(
    payload: CustomerUserCreate,
    db: DBSession,
) -> CustomerUserResponse:
    """Create a new customer user (zone_admin only)."""
    try:
        customer = await customer_user_service.create(db, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return CustomerUserResponse.model_validate(customer)


@router.get(
    "",
    response_model=list[CustomerUserResponse],
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def list_customers(
    db: DBSession,
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
) -> list[CustomerUserResponse]:
    """List customer users with skip/limit pagination (zone_admin only)."""
    customers = await customer_user_service.get_multi(db, skip=skip, limit=limit)
    return [CustomerUserResponse.model_validate(customer) for customer in customers]


@router.get(
    "/{id}",
    response_model=CustomerUserResponse,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def get_customer(id: uuid.UUID, db: DBSession) -> CustomerUserResponse:
    """Fetch a single customer user by ID (zone_admin only)."""
    customer = await customer_user_service.get_by_id(db, id)
    if customer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Customer user not found",
        )
    return CustomerUserResponse.model_validate(customer)


@router.patch(
    "/{id}",
    response_model=CustomerUserResponse,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def update_customer(
    id: uuid.UUID,
    payload: CustomerUserUpdate,
    db: DBSession,
) -> CustomerUserResponse:
    """Partially update an existing customer user (zone_admin only)."""
    customer = await customer_user_service.get_by_id(db, id)
    if customer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Customer user not found",
        )
    try:
        updated = await customer_user_service.update(db, customer, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return CustomerUserResponse.model_validate(updated)


@router.delete(
    "/{id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def delete_customer(id: uuid.UUID, db: DBSession) -> None:
    """Delete a customer user by ID (zone_admin only)."""
    deleted = await customer_user_service.delete(db, id)
    if deleted is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Customer user not found",
        )
