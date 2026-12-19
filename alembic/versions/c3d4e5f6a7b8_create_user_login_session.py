"""create user_login_session table

PostgreSQL-backed refresh-token sessions keyed by (user_id, device_key).

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-12-17 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d4e5f6a7b8"
down_revision: str | Sequence[str] | None = "b2c3d4e5f6a7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the user_login_session table and its indexes."""
    op.create_table(
        "user_login_session",
        sa.Column(
            "id",
            sa.BigInteger(),
            sa.Identity(always=True),
            nullable=False,
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("device_key", sa.String(length=128), nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_refresh_token_hash", sa.String(length=64), nullable=True),
        sa.Column(
            "login_time",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=32), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("ip_address", postgresql.INET(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_login_session")),
        sa.UniqueConstraint(
            "refresh_token_hash",
            name=op.f("uq_user_login_session_refresh_token_hash"),
        ),
        sa.UniqueConstraint(
            "user_id",
            "device_key",
            name=op.f("uq_user_login_session_user_device"),
        ),
    )
    op.create_index(
        op.f("ix_user_login_session_previous_refresh_token_hash"),
        "user_login_session",
        ["previous_refresh_token_hash"],
        unique=False,
    )
    op.create_index(
        op.f("ix_user_login_session_expires_at"),
        "user_login_session",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    """Drop the user_login_session table and its indexes."""
    op.drop_index(
        op.f("ix_user_login_session_expires_at"),
        table_name="user_login_session",
    )
    op.drop_index(
        op.f("ix_user_login_session_previous_refresh_token_hash"),
        table_name="user_login_session",
    )
    op.drop_table("user_login_session")
