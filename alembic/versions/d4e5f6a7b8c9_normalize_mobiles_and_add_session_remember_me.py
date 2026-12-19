"""normalize user mobiles to E.164 and add remember_me to user_login_session

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-12-18 00:00:00.000000

"""

from collections import defaultdict
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op
from app.core.phone import normalize_e164_mobile

# revision identifiers, used by Alembic.
revision: str = "d4e5f6a7b8c9"
down_revision: str | Sequence[str] | None = "c3d4e5f6a7b8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_USER_TABLES = ("merchant_user", "delivery_user", "zone_admin", "customer_user")


def upgrade() -> None:
    """Add remember_me to user_login_session and normalize user mobile columns."""
    op.add_column(
        "user_login_session",
        sa.Column(
            "remember_me",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )

    conn = op.get_bind()
    for table_name in _USER_TABLES:
        rows = conn.execute(sa.text(f"SELECT id, mobile FROM {table_name}")).fetchall()
        by_normalized: dict[str, list[tuple[object, str]]] = defaultdict(list)
        invalid: list[str] = []

        for row_id, raw_mobile in rows:
            try:
                normalized = normalize_e164_mobile(raw_mobile)
            except ValueError as exc:
                invalid.append(f"id={row_id} mobile={raw_mobile!r} ({exc})")
                continue
            by_normalized[normalized].append((row_id, raw_mobile))

        collisions = {
            norm: entries for norm, entries in by_normalized.items() if len(entries) > 1
        }
        if invalid or collisions:
            parts: list[str] = []
            if collisions:
                formatted = "; ".join(
                    f"{norm}: {[f'{uid}:{raw}' for uid, raw in entries]}"
                    for norm, entries in collisions.items()
                )
                parts.append(f"collisions=[{formatted}]")
            if invalid:
                parts.append(f"invalid={invalid}")
            raise RuntimeError(
                f"Cannot normalize mobiles in '{table_name}'; resolve conflicts first: "
                + ", ".join(parts)
            )

        for normalized, entries in by_normalized.items():
            row_id, raw_mobile = entries[0]
            if raw_mobile != normalized:
                conn.execute(
                    sa.text(f"UPDATE {table_name} SET mobile = :mobile WHERE id = :id"),
                    {"mobile": normalized, "id": row_id},
                )


def downgrade() -> None:
    """Drop remember_me from user_login_session (mobile normalization is kept)."""
    op.drop_column("user_login_session", "remember_me")
