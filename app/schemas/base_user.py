import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
    model_validator,
)

_MOBILE_RE = re.compile(r"^\+?[0-9\s\-()]{7,20}$")


def validate_mobile(value: str) -> str:
    """Validate and normalize whitespace on a mobile number string."""
    cleaned = value.strip()
    if not _MOBILE_RE.match(cleaned):
        raise ValueError("Invalid mobile number format")
    digit_count = sum(ch.isascii() and ch.isdigit() for ch in cleaned)
    if not 7 <= digit_count <= 15:
        raise ValueError("Mobile number must contain between 7 and 15 digits")
    return cleaned


def _normalize_email(value: EmailStr) -> str:
    """Normalize an email address to lowercase."""
    return str(value).strip().lower()


def validate_password(value: str) -> str:
    """Validate password length (8-128) and character complexity (letter + digit)."""
    if not 8 <= len(value) <= 128:
        raise ValueError("Password must be between 8 and 128 characters long")
    if not any(ch.isalpha() for ch in value):
        raise ValueError("Password must contain at least one letter")
    if not any(ch.isdigit() for ch in value):
        raise ValueError("Password must contain at least one digit")
    return value


NonEmptyName = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255),
]
MobileStr = Annotated[str, AfterValidator(validate_mobile)]
NormalizedEmail = Annotated[EmailStr, AfterValidator(_normalize_email)]
PasswordStr = Annotated[str, AfterValidator(validate_password)]


class UserCreateBase(BaseModel):
    """Shared creation schema for user entities."""

    fullname: NonEmptyName
    email: NormalizedEmail
    mobile: MobileStr
    properties: dict[str, Any] = Field(default_factory=dict)
    active: bool = True
    email_verified_status: bool = False


class UserWithPasswordCreateBase(UserCreateBase):
    """Creation schema for user entities that authenticate with email and password."""

    password: PasswordStr


class UserUpdateBase(BaseModel):
    """Shared partial-update schema for user entities."""

    fullname: NonEmptyName | None = None
    email: NormalizedEmail | None = None
    mobile: MobileStr | None = None
    properties: dict[str, Any] | None = None
    active: bool | None = None
    email_verified_status: bool | None = None

    @model_validator(mode="after")
    def reject_explicit_nulls(self) -> Self:
        """Disallow explicit null values for non-nullable columns."""
        for field_name in self.model_fields_set:
            if getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class UserResponseBase(BaseModel):
    """Shared response schema for user entities."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    fullname: str
    email: EmailStr
    mobile: str
    properties: dict[str, Any]
    active: bool
    email_verified_status: bool
    created_at: datetime
    updated_at: datetime