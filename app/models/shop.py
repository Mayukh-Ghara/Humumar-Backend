import uuid
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from sqlalchemy import DateTime, ForeignKey, Identity, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import ENUM as PG_ENUM
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.address import Address
    from app.models.inventory import Inventory
    from app.models.merchant_user import MerchantUser


class ShopCategory(StrEnum):
    """Allowed values for the PostgreSQL ``shop_category`` enum."""

    GROCERY = "grocery"
    CLOTHING = "clothing"


SHOP_CATEGORY_ENUM = PG_ENUM(
    ShopCategory,
    name="shop_category",
    create_type=False,
    values_callable=lambda enum_cls: [member.value for member in enum_cls],
)


class Shop(Base):
    """SQLAlchemy model for the shop table."""

    __tablename__ = "shop"
    __table_args__ = (
        UniqueConstraint("id", "merchant_user_id", name="uq_shop_id_merchant_user_id"),
    )

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    merchant_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("merchant_user.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    address_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("address.id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    shop_category: Mapped[ShopCategory] = mapped_column(SHOP_CATEGORY_ENUM, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    logo_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    image_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    properties: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    merchant_user: Mapped["MerchantUser"] = relationship(
        "MerchantUser",
        back_populates="shops",
    )
    address: Mapped["Address"] = relationship(
        "Address",
        back_populates="shop",
        uselist=False,
    )
    inventories: Mapped[list["Inventory"]] = relationship(
        "Inventory",
        back_populates="shop",
        cascade="all, delete-orphan",
        passive_deletes=True,
        overlaps="inventories,merchant_user",
    )
