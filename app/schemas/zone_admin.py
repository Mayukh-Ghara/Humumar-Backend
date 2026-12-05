from app.schemas.base_user import (
    UserResponseBase,
    UserUpdateBase,
    UserWithPasswordCreateBase,
)


class ZoneAdminCreate(UserWithPasswordCreateBase):
    """Schema for creating a zone admin."""


class ZoneAdminUpdate(UserUpdateBase):
    """Schema for partially updating a zone admin."""


class ZoneAdminResponse(UserResponseBase):
    """Schema for zone admin API responses."""
