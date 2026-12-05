"""restructure customer_user and add otp_challenge

Revision ID: a1d788bbd360
Revises: a779e0d7d458
Create Date: 2026-12-03 18:20:31.520702

Migration notes for existing customer_user rows:
- Existing rows retain all existing columns and data; no columns are dropped.
- mobile_verified_status defaults to FALSE for existing rows so customers must verify
  their mobile number via OTP on first login.
- Existing non-null mobile values are normalized to E.164 (using phonenumbers) when valid
  and non-colliding. Any row whose mobile cannot be parsed/validated as E.164 or would
  collide with another row is flagged via a warning and left unchanged for manual cleanup.
"""

import logging
from collections.abc import Sequence

import phonenumbers
import sqlalchemy as sa
from phonenumbers import NumberParseException, PhoneNumberFormat

from alembic import context, op

logger = logging.getLogger("alembic.runtime.migration")

# revision identifiers, used by Alembic.
revision: str = "a1d788bbd360"
down_revision: str | Sequence[str] | None = "a779e0d7d458"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _try_normalize_e164(raw_mobile: str) -> str | None:
    """Return E.164 formatted mobile if valid, otherwise None."""
    cleaned = raw_mobile.strip()
    if not cleaned.startswith("+"):
        return None
    try:
        parsed = phonenumbers.parse(cleaned, None)
    except NumberParseException:
        return None
    if not phonenumbers.is_possible_number(parsed) or not phonenumbers.is_valid_number(parsed):
        return None
    return phonenumbers.format_number(parsed, PhoneNumberFormat.E164)


def _normalize_existing_customer_rows() -> None:
    """Best-effort E.164 mobile and lowercase email normalization for existing rows."""
    bind = op.get_bind()
    rows = bind.execute(sa.text("SELECT id, email, mobile FROM customer_user")).fetchall()
    seen_mobiles = {row.mobile for row in rows if row.mobile is not None}
    seen_emails = {row.email for row in rows if row.email is not None}

    for row in rows:
        if row.email is not None:
            lowered_email = row.email.strip().lower()
            if lowered_email != row.email:
                if lowered_email in seen_emails:
                    logger.warning(
                        "customer_user id=%s email could not be lowercased due to collision",
                        row.id,
                    )
                else:
                    bind.execute(
                        sa.text("UPDATE customer_user SET email = :email WHERE id = :id"),
                        {"email": lowered_email, "id": row.id},
                    )
                    seen_emails.discard(row.email)
                    seen_emails.add(lowered_email)

        if row.mobile is not None:
            normalized = _try_normalize_e164(row.mobile)
            if normalized is None:
                logger.warning(
                    "customer_user id=%s has unnormalizable mobile; manual E.164 cleanup needed",
                    row.id,
                )
                continue
            if normalized != row.mobile:
                if normalized in seen_mobiles:
                    logger.warning(
                        "customer_user id=%s mobile E.164 normalization collides with existing row",
                        row.id,
                    )
                else:
                    bind.execute(
                        sa.text("UPDATE customer_user SET mobile = :mobile WHERE id = :id"),
                        {"mobile": normalized, "id": row.id},
                    )
                    seen_mobiles.discard(row.mobile)
                    seen_mobiles.add(normalized)


def upgrade() -> None:
    """Upgrade schema."""
    op.alter_column(
        "customer_user",
        "fullname",
        existing_type=sa.String(length=255),
        nullable=True,
    )
    op.alter_column(
        "customer_user",
        "email",
        existing_type=sa.String(length=320),
        nullable=True,
    )
    op.alter_column(
        "customer_user",
        "mobile",
        existing_type=sa.String(length=32),
        nullable=True,
    )
    op.add_column("customer_user", sa.Column("gender", sa.String(length=32), nullable=True))
    op.add_column("customer_user", sa.Column("date_of_birth", sa.Date(), nullable=True))
    op.add_column(
        "customer_user",
        sa.Column(
            "mobile_verified_status",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
    )
    op.add_column(
        "customer_user",
        sa.Column("profile_completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "gender_valid",
        "customer_user",
        "gender IS NULL OR gender IN ('male', 'female', 'other', 'prefer_not_to_say')",
    )

    if not context.is_offline_mode():
        _normalize_existing_customer_rows()

    op.create_table(
        "otp_challenge",
        sa.Column(
            "id",
            sa.UUID(),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("mobile", sa.String(length=32), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "purpose",
            sa.String(length=32),
            server_default=sa.text("'customer_login'"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "attempts",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_otp_challenge")),
    )
    op.create_index(
        "ix_otp_challenge_mobile_created_at",
        "otp_challenge",
        ["mobile", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_otp_challenge_mobile_created_at", table_name="otp_challenge")
    op.drop_table("otp_challenge")

    op.drop_constraint(op.f("ck_customer_user_gender_valid"), "customer_user", type_="check")
    op.drop_column("customer_user", "profile_completed_at")
    op.drop_column("customer_user", "mobile_verified_status")
    op.drop_column("customer_user", "date_of_birth")
    op.drop_column("customer_user", "gender")
    op.alter_column(
        "customer_user",
        "mobile",
        existing_type=sa.String(length=32),
        nullable=False,
    )
    op.alter_column(
        "customer_user",
        "email",
        existing_type=sa.String(length=320),
        nullable=False,
    )
    op.alter_column(
        "customer_user",
        "fullname",
        existing_type=sa.String(length=255),
        nullable=False,
    )
