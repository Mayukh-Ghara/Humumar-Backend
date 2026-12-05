"""add password_hash to user tables

Revision ID: a779e0d7d458
Revises: 9b7a6d71f515
Create Date: 2026-12-03 18:11:57.894031

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a779e0d7d458"
down_revision: str | Sequence[str] | None = "9b7a6d71f515"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_USER_TABLES: tuple[str, ...] = (
    "merchant_user",
    "customer_user",
    "delivery_user",
    "zone_admin",
)


def upgrade() -> None:
    """Upgrade schema by adding nullable password_hash to all user tables."""
    for table_name in _USER_TABLES:
        op.add_column(
            table_name,
            sa.Column("password_hash", sa.String(length=255), nullable=True),
        )


def downgrade() -> None:
    """Downgrade schema by removing password_hash from all user tables."""
    for table_name in reversed(_USER_TABLES):
        op.drop_column(table_name, "password_hash")
