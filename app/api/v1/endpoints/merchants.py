import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.deps import DBSession, require_roles, require_self_or_zone_admin
from app.schemas.merchant_user import (
    MerchantUserCreate,
    MerchantUserResponse,
    MerchantUserUpdate,
)
from app.services.base_user_service import ConflictError
from app.services.merchant_user_service import merchant_user_service

router = APIRouter(prefix="/merchants", tags=["merchants"])


@router.post(
    "",
    response_model=MerchantUserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_merchant(
    payload: MerchantUserCreate,
    db: DBSession,
) -> MerchantUserResponse:
    """Create a new merchant user."""
    try:
        merchant = await merchant_user_service.create(db, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return MerchantUserResponse.model_validate(merchant)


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