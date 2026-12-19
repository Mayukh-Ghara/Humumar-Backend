"""add address, shop, and inventory tables

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-18 00:30:00.000000

"""

from collections.abc import Sequence

import geoalchemy2
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e5f6a7b8c9d0"
down_revision: str | Sequence[str] | None = "d4e5f6a7b8c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SHOP_CATEGORY_VALUES = (
    "grocery",
    "restaurant",
    "pharmacy",
    "bakery",
    "electronics",
    "fashion",
    "other",
)


def upgrade() -> None:
    """Enable PostGIS, create shop_category enum, and create address/shop/inventory."""
    op.execute("CREATE EXTENSION IF NOT EXISTS postgis")

    shop_category_enum = postgresql.ENUM(*_SHOP_CATEGORY_VALUES, name="shop_category")
    shop_category_enum.create(op.get_bind(), checkfirst=True)

    op.create_table(
        "address",
        sa.Column("id", sa.Integer(), sa.Identity(always=False), nullable=False),
        sa.Column(
            "point_geom",
            geoalchemy2.types.Geometry(
                geometry_type="POINT",
                srid=4326,
                spatial_index=False,
                from_text="ST_GeomFromEWKT",
                name="geometry",
            ),
            nullable=True,
        ),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("district", sa.String(), nullable=True),
        sa.Column("city", sa.String(), nullable=False),
        sa.Column("locality", sa.String(), nullable=True),
        sa.Column("pincode", sa.Integer(), nullable=False),
        sa.Column("digipin", sa.String(length=16), nullable=True),
        sa.Column("landmark", sa.Text(), nullable=True),
        sa.Column("zone_id", sa.Integer(), nullable=True),
        sa.Column("user_id", sa.UUID(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "pincode BETWEEN 100000 AND 999999",
            name=op.f("ck_address_pincode_range"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_address")),
    )
    op.create_index(
        "idx_address_point_geom",
        "address",
        ["point_geom"],
        unique=False,
        postgresql_using="gist",
    )
    op.create_index(op.f("ix_address_digipin"), "address", ["digipin"], unique=False)
    op.create_index(op.f("ix_address_zone_id"), "address", ["zone_id"], unique=False)
    op.create_index(op.f("ix_address_user_id"), "address", ["user_id"], unique=False)

    op.create_table(
        "shop",
        sa.Column("id", sa.Integer(), sa.Identity(always=False), nullable=False),
        sa.Column("merchant_user_id", sa.UUID(), nullable=False),
        sa.Column("address_id", sa.Integer(), nullable=False),
        sa.Column(
            "shop_category",
            postgresql.ENUM(*_SHOP_CATEGORY_VALUES, name="shop_category", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "properties",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["address_id"],
            ["address.id"],
            name=op.f("fk_shop_address_id_address"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["merchant_user_id"],
            ["merchant_user.id"],
            name=op.f("fk_shop_merchant_user_id_merchant_user"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_shop")),
        sa.UniqueConstraint("address_id", name=op.f("uq_shop_address_id")),
        sa.UniqueConstraint("id", "merchant_user_id", name="uq_shop_id_merchant_user_id"),
    )
    op.create_index(op.f("ix_shop_merchant_user_id"), "shop", ["merchant_user_id"], unique=False)

    op.create_table(
        "inventory",
        sa.Column("id", sa.Integer(), sa.Identity(always=False), nullable=False),
        sa.Column("merchant_user_id", sa.UUID(), nullable=False),
        sa.Column("shop_id", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["merchant_user_id"],
            ["merchant_user.id"],
            name=op.f("fk_inventory_merchant_user_id_merchant_user"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["shop_id", "merchant_user_id"],
            ["shop.id", "shop.merchant_user_id"],
            name="fk_inventory_shop_id_merchant_user_id_shop",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_inventory")),
    )
    op.create_index(
        op.f("ix_inventory_merchant_user_id"),
        "inventory",
        ["merchant_user_id"],
        unique=False,
    )
    op.create_index(op.f("ix_inventory_shop_id"), "inventory", ["shop_id"], unique=False)


def downgrade() -> None:
    """Drop inventory, shop, address, and shop_category enum (keeping postgis)."""
    op.drop_index(op.f("ix_inventory_shop_id"), table_name="inventory")
    op.drop_index(op.f("ix_inventory_merchant_user_id"), table_name="inventory")
    op.drop_table("inventory")

    op.drop_index(op.f("ix_shop_merchant_user_id"), table_name="shop")
    op.drop_table("shop")

    op.drop_index(op.f("ix_address_user_id"), table_name="address")
    op.drop_index(op.f("ix_address_zone_id"), table_name="address")
    op.drop_index(op.f("ix_address_digipin"), table_name="address")
    op.drop_index("idx_address_point_geom", table_name="address", postgresql_using="gist")
    op.drop_table("address")

    postgresql.ENUM(*_SHOP_CATEGORY_VALUES, name="shop_category").drop(
        op.get_bind(),
        checkfirst=True,
    )
