import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.deps import DBSession, require_roles, require_self_or_zone_admin
from app.schemas.zone_admin import (
    ZoneAdminCreate,
    ZoneAdminResponse,
    ZoneAdminUpdate,
)
from app.services.base_user_service import ConflictError
from app.services.zone_admin_service import zone_admin_service

router = APIRouter(prefix="/zone-admins", tags=["Zone Admins"])


@router.post(
    "",
    response_model=ZoneAdminResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def create_zone_admin(
    payload: ZoneAdminCreate,
    db: DBSession,
) -> ZoneAdminResponse:
    """Create a new zone admin."""
    try:
        zone_admin = await zone_admin_service.create(db, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ZoneAdminResponse.model_validate(zone_admin)


@router.get(
    "",
    response_model=list[ZoneAdminResponse],
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def list_zone_admins(
    db: DBSession,
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
) -> list[ZoneAdminResponse]:
    """List zone admins with skip/limit pagination."""
    zone_admins = await zone_admin_service.get_multi(db, skip=skip, limit=limit)
    return [ZoneAdminResponse.model_validate(admin) for admin in zone_admins]


@router.get(
    "/{id}",
    response_model=ZoneAdminResponse,
    dependencies=[Depends(require_self_or_zone_admin("zone_admin"))],
)
async def get_zone_admin(id: uuid.UUID, db: DBSession) -> ZoneAdminResponse:
    """Fetch a single zone admin by ID."""
    zone_admin = await zone_admin_service.get_by_id(db, id)
    if zone_admin is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Zone admin not found",
        )
    return ZoneAdminResponse.model_validate(zone_admin)


@router.patch(
    "/{id}",
    response_model=ZoneAdminResponse,
    dependencies=[Depends(require_self_or_zone_admin("zone_admin"))],
)
async def update_zone_admin(
    id: uuid.UUID,
    payload: ZoneAdminUpdate,
    db: DBSession,
) -> ZoneAdminResponse:
    """Partially update an existing zone admin."""
    zone_admin = await zone_admin_service.get_by_id(db, id)
    if zone_admin is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Zone admin not found",
        )
    try:
        updated = await zone_admin_service.update(db, zone_admin, payload)
    except ConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ZoneAdminResponse.model_validate(updated)


@router.delete(
    "/{id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_roles("zone_admin"))],
)
async def delete_zone_admin(id: uuid.UUID, db: DBSession) -> None:
    """Delete a zone admin by ID."""
    deleted = await zone_admin_service.delete(db, id)
    if deleted is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Zone admin not found",
        )
