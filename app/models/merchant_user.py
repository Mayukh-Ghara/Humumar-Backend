from typing import TYPE_CHECKING

from sqlalchemy import Boolean, String, false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base_user import BaseUser

if TYPE_CHECKING:
    from app.models.inventory import Inventory
    from app.models.shop import Shop


class MerchantUser(BaseUser):
    """SQLAlchemy model for the merchant_user table.

    ``email`` is optional for merchants who register and sign in via mobile.
    """

    __tablename__ = "merchant_user"

    email: Mapped[str | None] = mapped_column(  # type: ignore[assignment]
        String(320),
        unique=True,
        index=True,
        nullable=True,
    )
    mobile_verified_status: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=false(),
    )

    shops: Mapped[list["Shop"]] = relationship(
        "Shop",
        back_populates="merchant_user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    inventories: Mapped[list["Inventory"]] = relationship(
        "Inventory",
        back_populates="merchant_user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        overlaps="inventories,shop",
    )
