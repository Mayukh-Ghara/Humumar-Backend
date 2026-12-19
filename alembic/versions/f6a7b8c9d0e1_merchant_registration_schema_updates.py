"""merchant registration schema updates

- Make merchant_user.email nullable (merchant_user only) and add mobile_verified_status
- Add name, description, logo_url, image_url to shop
- Rebuild shop_category enum to exactly ('grocery', 'clothing')
- Backfill NULL district/locality in address with 'Unknown' and enforce NOT NULL

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-18 15:30:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f6a7b8c9d0e1"
down_revision: str | Sequence[str] | None = "e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply merchant registration schema changes."""
    # 1. merchant_user: nullable email (keep unique index) + mobile_verified_status
    op.alter_column(
        "merchant_user",
        "email",
        existing_type=sa.String(length=320),
        nullable=True,
    )
    op.add_column(
        "merchant_user",
        sa.Column(
            "mobile_verified_status",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
    )

    # 2. shop: add name, description, logo_url, image_url
    op.add_column(
        "shop",
        sa.Column(
            "name",
            sa.String(length=150),
            server_default=sa.text("''"),
            nullable=False,
        ),
    )
    op.alter_column("shop", "name", server_default=None)
    op.add_column("shop", sa.Column("description", sa.Text(), nullable=True))
    op.add_column("shop", sa.Column("logo_url", sa.String(length=500), nullable=True))
    op.add_column("shop", sa.Column("image_url", sa.String(length=500), nullable=True))

    # 3. shop_category enum: rebuild to ('grocery', 'clothing')
    conn = op.get_bind()
    has_enum = conn.execute(
        sa.text("SELECT 1 FROM pg_type WHERE typname = 'shop_category'")
    ).scalar()
    if has_enum:
        op.execute("ALTER TYPE shop_category RENAME TO shop_category_old")
        op.execute("CREATE TYPE shop_category AS ENUM ('grocery', 'clothing')")
        op.execute(
            """
            ALTER TABLE shop
            ALTER COLUMN shop_category TYPE shop_category
            USING (
                CASE shop_category::text
                    WHEN 'fashion' THEN 'clothing'
                    WHEN 'grocery' THEN 'grocery'
                    ELSE 'grocery'
                END
            )::shop_category
            """
        )
        op.execute("DROP TYPE shop_category_old")
    else:
        op.execute("CREATE TYPE shop_category AS ENUM ('grocery', 'clothing')")

    # 4. address: backfill NULL district/locality with 'Unknown', then make NOT NULL
    op.execute("UPDATE address SET district = 'Unknown' WHERE district IS NULL")
    op.execute("UPDATE address SET locality = 'Unknown' WHERE locality IS NULL")
    op.alter_column(
        "address",
        "district",
        existing_type=sa.String(),
        nullable=False,
    )
    op.alter_column(
        "address",
        "locality",
        existing_type=sa.String(),
        nullable=False,
    )


def downgrade() -> None:
    """Revert merchant registration schema changes."""
    op.alter_column(
        "address",
        "locality",
        existing_type=sa.String(),
        nullable=True,
    )
    op.alter_column(
        "address",
        "district",
        existing_type=sa.String(),
        nullable=True,
    )

    op.execute("ALTER TYPE shop_category RENAME TO shop_category_new")
    op.execute(
        "CREATE TYPE shop_category AS ENUM "
        "('grocery', 'restaurant', 'pharmacy', 'bakery', 'electronics', 'fashion', 'other')"
    )
    op.execute(
        """
        ALTER TABLE shop
        ALTER COLUMN shop_category TYPE shop_category
        USING (
            CASE shop_category::text
                WHEN 'clothing' THEN 'fashion'
                ELSE 'grocery'
            END
        )::shop_category
        """
    )
    op.execute("DROP TYPE shop_category_new")

    op.drop_column("shop", "image_url")
    op.drop_column("shop", "logo_url")
    op.drop_column("shop", "description")
    op.drop_column("shop", "name")

    op.drop_column("merchant_user", "mobile_verified_status")
    # Note: assumes no merchant_user rows with NULL email exist before downgrading.
    op.alter_column(
        "merchant_user",
        "email",
        existing_type=sa.String(length=320),
        nullable=False,
    )
