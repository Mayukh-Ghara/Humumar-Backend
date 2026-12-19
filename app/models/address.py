import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from geoalchemy2 import Geometry, WKBElement
from sqlalchemy import CheckConstraint, DateTime, Identity, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.shop import Shop


class Address(Base):
    """SQLAlchemy model for the address table with optional PostGIS point geometry."""

    __tablename__ = "address"
    __table_args__ = (
        CheckConstraint("pincode BETWEEN 100000 AND 999999", name="pincode_range"),
    )

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    point_geom: Mapped[WKBElement | None] = mapped_column(
        Geometry(geometry_type="POINT", srid=4326, spatial_index=True),
        nullable=True,
    )
    state: Mapped[str] = mapped_column(String, nullable=False)
    district: Mapped[str] = mapped_column(String, nullable=False)
    city: Mapped[str] = mapped_column(String, nullable=False)
    locality: Mapped[str] = mapped_column(String, nullable=False)
    pincode: Mapped[int] = mapped_column(Integer, nullable=False)
    digipin: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    landmark: Mapped[str | None] = mapped_column(Text, nullable=True)
    # No FK yet because no zone table exists in the schema.
    zone_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    # TODO: Add FK once it is clear which user table this references (customer_user exists).
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
        index=True,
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

    shop: Mapped["Shop | None"] = relationship(
        "Shop",
        back_populates="address",
        uselist=False,
    )
