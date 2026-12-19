import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, ForeignKeyConstraint, Identity, Integer
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.merchant_user import MerchantUser
    from app.models.shop import Shop


class Inventory(Base):
    """SQLAlchemy model for the inventory table.

    Composite FK ``(shop_id, merchant_user_id) -> shop(id, merchant_user_id)``
    guarantees an inventory row always belongs to the same merchant as its shop.
    """

    __tablename__ = "inventory"
    __table_args__ = (
        ForeignKeyConstraint(
            ["shop_id", "merchant_user_id"],
            ["shop.id", "shop.merchant_user_id"],
            ondelete="CASCADE",
            name="fk_inventory_shop_id_merchant_user_id_shop",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    merchant_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("merchant_user.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    shop_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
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

    shop: Mapped["Shop"] = relationship(
        "Shop",
        back_populates="inventories",
        foreign_keys="[Inventory.shop_id, Inventory.merchant_user_id]",
        overlaps="inventories,merchant_user",
    )
    merchant_user: Mapped["MerchantUser"] = relationship(
        "MerchantUser",
        back_populates="inventories",
        foreign_keys="[Inventory.merchant_user_id]",
        overlaps="inventories,shop",
    )
