import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.deps import DBSession, require_roles, require_self_or_zone_admin
from app.schemas.delivery_user import (
    DeliveryUserCreate,
    DeliveryUserResponse,
    DeliveryUserUpdate,
)
from app.services.base_user_service import ConflictError
from app.services.delivery_user_service import delivery_user_service

router = APIRouter(prefix="/delivery-users", tags=["delivery-users"])


@router.post(
    "",
    response_model=DeliveryUserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_delivery_user(
    payload: DeliveryUserCreate,
    db: DBSession,
) -> DeliveryUserResponse:
    """Create a new delivery user."""
    try:
        delivery_user = await delivery_user_service.create(db, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return DeliveryUserResponse.model_validate(delivery_user)


@router.get(
    "",
    response_model=list[DeliveryUserResponse],
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def list_delivery_users(
    db: DBSession,
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
) -> list[DeliveryUserResponse]:
    """List delivery users with skip/limit pagination."""
    delivery_users = await delivery_user_service.get_multi(db, skip=skip, limit=limit)
    return [DeliveryUserResponse.model_validate(user) for user in delivery_users]


@router.get(
    "/{id}",
    response_model=DeliveryUserResponse,
    dependencies=[Depends(require_self_or_zone_admin("delivery"))],
)
async def get_delivery_user(id: uuid.UUID, db: DBSession) -> DeliveryUserResponse:
    """Fetch a single delivery user by ID."""
    delivery_user = await delivery_user_service.get_by_id(db, id)
    if delivery_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivery user not found",
        )
    return DeliveryUserResponse.model_validate(delivery_user)


@router.patch(
    "/{id}",
    response_model=DeliveryUserResponse,
    dependencies=[Depends(require_self_or_zone_admin("delivery"))],
)
async def update_delivery_user(
    id: uuid.UUID,
    payload: DeliveryUserUpdate,
    db: DBSession,
) -> DeliveryUserResponse:
    """Partially update an existing delivery user."""
    delivery_user = await delivery_user_service.get_by_id(db, id)
    if delivery_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivery user not found",
        )
    try:
        updated = await delivery_user_service.update(db, delivery_user, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return DeliveryUserResponse.model_validate(updated)


@router.delete(
    "/{id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def delete_delivery_user(id: uuid.UUID, db: DBSession) -> None:
    """Delete a delivery user by ID."""
    deleted = await delivery_user_service.delete(db, id)
    if deleted is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivery user not found",
        )