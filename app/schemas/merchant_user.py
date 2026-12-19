from typing import Self

from pydantic import EmailStr, model_validator

from app.schemas.base_user import (
    NormalizedEmail,
    UserResponseBase,
    UserUpdateBase,
    UserWithPasswordCreateBase,
)


class MerchantUserCreate(UserWithPasswordCreateBase):
    """Schema for creating a merchant user (email optional)."""

    email: NormalizedEmail | None = None  # type: ignore[assignment]


class MerchantUserUpdate(UserUpdateBase):
    """Schema for partially updating a merchant user."""

    @model_validator(mode="after")
    def reject_explicit_nulls(self) -> Self:
        """Disallow explicit null values for non-nullable columns (email may be cleared)."""
        for field_name in self.model_fields_set - {"email"}:
            if getattr(self, field_name) is None:
                raise ValueError(f"Field '{field_name}' cannot be null")
        return self


class MerchantUserResponse(UserResponseBase):
    """Schema for merchant user API responses."""

    email: EmailStr | None = None  # type: ignore[assignment]
    mobile_verified_status: bool = False