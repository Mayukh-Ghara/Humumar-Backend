from datetime import date, datetime

from sqlalchemy import Boolean, CheckConstraint, Date, DateTime, String, false
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base_user import BaseUser


class CustomerUser(BaseUser):
    """SQLAlchemy model for the customer_user table.

    Customers authenticate passwordlessly via mobile number + OTP.
    ``mobile`` is the primary identifier and is required.
    ``email`` and ``password_hash`` are optional and not used for login.
    """

    __tablename__ = "customer_user"
    __table_args__ = (
        CheckConstraint(
            "gender IS NULL OR gender IN ('male', 'female', 'other', 'prefer_not_to_say')",
            name="gender_valid",
        ),
    )

    fullname: Mapped[str | None] = mapped_column(String(255), nullable=True)  # type: ignore[assignment]
    email: Mapped[str | None] = mapped_column(  # type: ignore[assignment]
        String(320),
        unique=True,
        index=True,
        nullable=True,
    )
    mobile: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        index=True,
        nullable=False,
    )
    auth_provider: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="mobile_otp",
        server_default="mobile_otp",
    )
    gender: Mapped[str | None] = mapped_column(String(32), nullable=True)
    date_of_birth: Mapped[date | None] = mapped_column(Date, nullable=True)
    mobile_verified_status: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=false(),
    )
    profile_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    @property
    def profile_completed(self) -> bool:
        """Return True once the customer has completed their profile."""
        return self.profile_completed_at is not None
