from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.item import Item
from app.schemas.item import ItemCreate


async def create_item(db: AsyncSession, payload: ItemCreate) -> Item:
    item = Item(name=payload.name)
    db.add(item)
    await db.commit()
    await db.refresh(item)
    return item


async def list_items(db: AsyncSession, limit: int = 50, offset: int = 0) -> list[Item]:
    result = await db.scalars(select(Item).limit(limit).offset(offset))
    return list(result.all())
