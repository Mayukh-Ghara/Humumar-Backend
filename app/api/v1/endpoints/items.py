from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.schemas.item import ItemCreate, ItemRead
from app.services import item_service

router = APIRouter(prefix="/items", tags=["items"])
DBSession = Annotated[AsyncSession, Depends(get_db)]


@router.post("/", response_model=ItemRead, status_code=status.HTTP_201_CREATED)
async def create_item(payload: ItemCreate, db: DBSession) -> ItemRead:
    item = await item_service.create_item(db, payload)
    return ItemRead.model_validate(item)


@router.get("/", response_model=list[ItemRead])
async def list_items(db: DBSession, limit: int = 50, offset: int = 0) -> list[ItemRead]:
    items = await item_service.list_items(db, limit=limit, offset=offset)
    return [ItemRead.model_validate(item) for item in items]
