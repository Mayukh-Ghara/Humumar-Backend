"""customer mobile primary identity

Make mobile NOT NULL for customer_user (mobile is the primary login identifier)
and add auth_provider column.

Revision ID: b2c3d4e5f6a7
Revises: a1d788bbd360
Create Date: 2026-12-15 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b2c3d4e5f6a7"
down_revision: str | Sequence[str] | None = "a1d788bbd360"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Make mobile required and add auth_provider to customer_user."""
    # Existing rows must already have a mobile value; otherwise this will fail.
    op.alter_column(
        "customer_user",
        "mobile",
        existing_type=sa.String(length=32),
        nullable=False,
    )
    op.add_column(
        "customer_user",
        sa.Column(
            "auth_provider",
            sa.String(length=32),
            nullable=False,
            server_default="mobile_otp",
        ),
    )


def downgrade() -> None:
    """Revert auth_provider and make mobile nullable again."""
    op.drop_column("customer_user", "auth_provider")
    op.alter_column(
        "customer_user",
        "mobile",
        existing_type=sa.String(length=32),
        nullable=True,
    )
