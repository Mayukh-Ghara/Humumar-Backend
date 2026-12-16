import uuid
from datetime import UTC, date, datetime
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
    model_validator,
)

from app.core.config import settings
from app.core.phone import normalize_e164_mobile
from app.schemas.base_user import NonEmptyName, NormalizedEmail

GenderType = Literal["male", "female", "other", "prefer_not_to_say"]


def validate_customer_dob(value: date) -> date:
    """Validate that date_of_birth is not in the future and meets minimum age."""
    today = datetime.now(UTC).date()
    if value > today:
        raise ValueError("date_of_birth cannot be in the future")
    age = today.year - value.year - ((today.month, today.day) < (value.month, value.day))
    if age < settings.MIN_CUSTOMER_AGE:
        raise ValueError(f"Customer must be at least {settings.MIN_CUSTOMER_AGE} years old")
    return value


E164MobileStr = Annotated[str, AfterValidator(normalize_e164_mobile)]
CustomerFullname = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=2, max_length=100),
]
CustomerDOB = Annotated[date, AfterValidator(validate_customer_dob)]


class CustomerUserCreate(BaseModel):
    """Schema for admin creation of a customer user.

    Mobile number is required; email is optional and not used for login.
    """

    fullname: NonEmptyName | None = None
    email: NormalizedEmail | None = None
    mobile: E164MobileStr
    gender: GenderType | None = None
    date_of_birth: CustomerDOB | None = None
    properties: dict[str, Any] = Field(default_factory=dict)
    active: bool = True
    email_verified_status: bool = False
    mobile_verified_status: bool = False


class CustomerUserUpdate(BaseModel):
    """Schema for admin partial update of a customer user."""

    fullname: NonEmptyName | None = None
    email: NormalizedEmail | None = None
    mobile: E164MobileStr | None = None
    gender: GenderType | None = None
    date_of_birth: CustomerDOB | None = None
    properties: dict[str, Any] | None = None
    active: bool | None = None
    email_verified_status: bool | None = None
    mobile_verified_status: bool | None = None

    @model_validator(mode="after")
    def reject_explicit_nulls_for_non_nullable(self) -> Self:
        """Disallow explicit null values for non-nullable boolean/jsonb columns."""
        non_nullable = {
            "properties",
            "active",
            "email_verified_status",
            "mobile_verified_status",
        }
        for field_name in self.model_fields_set & non_nullable:
            if getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class CustomerProfileUpdate(BaseModel):
    """Schema for a customer completing or updating their own profile."""

    model_config = ConfigDict(extra="forbid")

    fullname: CustomerFullname | None = None
    date_of_birth: CustomerDOB | None = None
    gender: GenderType | None = None
    email: NormalizedEmail | None = None

    @model_validator(mode="after")
    def reject_explicit_nulls(self) -> Self:
        """Disallow explicit null values on profile update fields."""
        for field_name in self.model_fields_set:
            if getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class CustomerDeleteRequest(BaseModel):
    """Payload for confirming customer account deletion via a 6-digit OTP."""

    model_config = ConfigDict(extra="forbid")

    otp: Annotated[str, StringConstraints(pattern=r"^\d{6}$")]


class CustomerUserResponse(BaseModel):
    """Schema for customer user API responses."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    fullname: str | None
    email: EmailStr | None
    mobile: str | None
    gender: GenderType | None
    date_of_birth: date | None
    properties: dict[str, Any]
    active: bool
    email_verified_status: bool
    mobile_verified_status: bool
    profile_completed_at: datetime | None
    profile_completed: bool
    created_at: datetime
    updated_at: datetime
