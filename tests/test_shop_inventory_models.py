import os
import uuid
from collections.abc import AsyncGenerator

import pytest
from geoalchemy2 import Geometry
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, UniqueConstraint, select
from sqlalchemy.dialects.postgresql import ENUM as PG_ENUM
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

import app.models  # noqa: F401
from app.core.config import settings
from app.db.base import Base
from app.models.address import Address
from app.models.inventory import Inventory
from app.models.merchant_user import MerchantUser
from app.models.shop import Shop, ShopCategory


def test_address_shop_inventory_metadata_and_relationships() -> None:
    """Verify table definitions, constraints, indexes, and ORM relationships."""
    assert {"address", "shop", "inventory"}.issubset(Base.metadata.tables.keys())

    addr_table = Base.metadata.tables["address"]
    assert isinstance(addr_table.columns["point_geom"].type, Geometry)
    assert addr_table.columns["point_geom"].type.geometry_type == "POINT"
    assert addr_table.columns["point_geom"].type.srid == 4326
    assert any(
        isinstance(c, CheckConstraint) and "100000" in str(c.sqltext) and "999999" in str(c.sqltext)
        for c in addr_table.constraints
    )
    addr_indexes = {idx.name: idx for idx in addr_table.indexes}
    assert any(
        idx.dialect_options["postgresql"].get("using") == "gist"
        and list(idx.columns.keys()) == ["point_geom"]
        for idx in addr_indexes.values()
    )
    assert any(list(idx.columns.keys()) == ["digipin"] for idx in addr_indexes.values())
    assert any(list(idx.columns.keys()) == ["zone_id"] for idx in addr_indexes.values())
    assert any(list(idx.columns.keys()) == ["user_id"] for idx in addr_indexes.values())

    shop_table = Base.metadata.tables["shop"]
    assert isinstance(shop_table.columns["shop_category"].type, PG_ENUM)
    assert shop_table.columns["shop_category"].type.name == "shop_category"
    assert isinstance(shop_table.columns["properties"].type, JSONB)
    assert any(
        isinstance(c, UniqueConstraint) and list(c.columns.keys()) == ["id", "merchant_user_id"]
        for c in shop_table.constraints
    )

    inv_table = Base.metadata.tables["inventory"]
    assert any(
        isinstance(c, ForeignKeyConstraint)
        and [el.parent.name for el in c.elements] == ["shop_id", "merchant_user_id"]
        and [el.column.name for el in c.elements] == ["id", "merchant_user_id"]
        and c.ondelete == "CASCADE"
        for c in inv_table.constraints
    )


@pytest.fixture
async def pg_session() -> AsyncGenerator[AsyncSession, None]:
    """Yield an async session connected to a live PostGIS-enabled PostgreSQL database.

    Uses ``TEST_DATABASE_URL`` (falling back to ``settings.DATABASE_URL``) and wraps
    each test in a rolled-back transaction/cleanup so tests stay isolated.
    """
    db_url = os.environ.get("TEST_DATABASE_URL") or str(settings.DATABASE_URL)
    engine: AsyncEngine = create_async_engine(db_url)
    try:
        async with engine.connect() as conn:
            await conn.execute(select(1))
    except Exception as exc:
        await engine.dispose()
        pytest.skip(f"Live PostgreSQL database unavailable for constraint tests: {exc}")

    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    created_merchant_ids: list[uuid.UUID] = []
    created_address_ids: list[int] = []

    async with session_factory() as session:
        session.info["created_merchant_ids"] = created_merchant_ids
        session.info["created_address_ids"] = created_address_ids
        try:
            yield session
        finally:
            await session.rollback()
            # Clean up any committed rows from this test
            for mid in created_merchant_ids:
                merchant = await session.get(MerchantUser, mid)
                if merchant is not None:
                    await session.delete(merchant)
            await session.commit()
            for aid in created_address_ids:
                addr = await session.get(Address, aid)
                if addr is not None:
                    await session.delete(addr)
            await session.commit()

    await engine.dispose()


async def _create_merchant(session: AsyncSession, suffix: str) -> MerchantUser:
    merchant = MerchantUser(
        fullname=f"Merchant {suffix}",
        email=f"shop-test-{suffix}-{uuid.uuid4().hex[:6]}@example.com",
        mobile=f"+9198{uuid.uuid4().int % 100000000:08d}",
        password_hash="hashed",
    )
    session.add(merchant)
    await session.flush()
    session.info["created_merchant_ids"].append(merchant.id)
    return merchant


async def _create_address(session: AsyncSession, pincode: int = 560001) -> Address:
    address = Address(
        state="Karnataka",
        district="Bengaluru Urban",
        city="Bengaluru",
        locality="Indiranagar",
        pincode=pincode,
    )
    session.add(address)
    await session.flush()
    session.info["created_address_ids"].append(address.id)
    return address


async def test_pg_shop_cannot_share_address(pg_session: AsyncSession) -> None:
    m1 = await _create_merchant(pg_session, "shared-1")
    m2 = await _create_merchant(pg_session, "shared-2")
    addr = await _create_address(pg_session)

    shop1 = Shop(
        merchant_user_id=m1.id,
        address_id=addr.id,
        name="Shop One",
        shop_category=ShopCategory.GROCERY,
    )
    pg_session.add(shop1)
    await pg_session.commit()

    shop2 = Shop(
        merchant_user_id=m2.id,
        address_id=addr.id,
        name="Shop Two",
        shop_category=ShopCategory.CLOTHING,
    )
    pg_session.add(shop2)
    with pytest.raises(IntegrityError):
        await pg_session.commit()
    await pg_session.rollback()


async def test_pg_delete_merchant_cascades_to_shops_and_inventories(
    pg_session: AsyncSession,
) -> None:
    merchant = await _create_merchant(pg_session, "cascade")
    addr = await _create_address(pg_session)
    shop = Shop(
        merchant_user_id=merchant.id,
        address_id=addr.id,
        name="Cascade Shop",
        shop_category=ShopCategory.GROCERY,
    )
    pg_session.add(shop)
    await pg_session.flush()

    inv = Inventory(merchant_user_id=merchant.id, shop_id=shop.id)
    pg_session.add(inv)
    await pg_session.commit()

    shop_id = shop.id
    inv_id = inv.id
    addr_id = addr.id

    await pg_session.delete(merchant)
    await pg_session.commit()
    pg_session.expire_all()

    assert await pg_session.scalar(select(Shop).where(Shop.id == shop_id)) is None
    assert await pg_session.scalar(select(Inventory).where(Inventory.id == inv_id)) is None
    # Address remains because shop->address is ON DELETE RESTRICT (shop was deleted, not address)
    assert await pg_session.scalar(select(Address).where(Address.id == addr_id)) is not None


async def test_pg_inventory_mismatched_merchant_rejected(pg_session: AsyncSession) -> None:
    owner = await _create_merchant(pg_session, "owner")
    other = await _create_merchant(pg_session, "other")
    addr = await _create_address(pg_session)

    shop = Shop(
        merchant_user_id=owner.id,
        address_id=addr.id,
        name="Owner Shop",
        shop_category=ShopCategory.CLOTHING,
    )
    pg_session.add(shop)
    await pg_session.commit()

    bad_inv = Inventory(merchant_user_id=other.id, shop_id=shop.id)
    pg_session.add(bad_inv)
    with pytest.raises(IntegrityError):
        await pg_session.commit()
    await pg_session.rollback()


async def test_pg_invalid_pincode_rejected(pg_session: AsyncSession) -> None:
    for invalid_pin in (99999, 1000000, -1):
        bad_addr = Address(
            state="Karnataka",
            district="Bengaluru Urban",
            city="Bengaluru",
            locality="Indiranagar",
            pincode=invalid_pin,
        )
        pg_session.add(bad_addr)
        with pytest.raises(IntegrityError):
            await pg_session.commit()
        await pg_session.rollback()
