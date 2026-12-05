from app.schemas.base_user import (
    UserResponseBase,
    UserUpdateBase,
    UserWithPasswordCreateBase,
)


class DeliveryUserCreate(UserWithPasswordCreateBase):
    """Schema for creating a delivery user."""


class DeliveryUserUpdate(UserUpdateBase):
    """Schema for partially updating a delivery user."""


class DeliveryUserResponse(UserResponseBase):
    """Schema for delivery user API responses."""