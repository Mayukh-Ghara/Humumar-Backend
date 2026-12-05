from app.schemas.base_user import (
    UserResponseBase,
    UserUpdateBase,
    UserWithPasswordCreateBase,
)


class MerchantUserCreate(UserWithPasswordCreateBase):
    """Schema for creating a merchant user."""


class MerchantUserUpdate(UserUpdateBase):
    """Schema for partially updating a merchant user."""


class MerchantUserResponse(UserResponseBase):
    """Schema for merchant user API responses."""