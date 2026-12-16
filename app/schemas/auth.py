import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

from app.core.security import UserRole
from app.schemas.base_user import NormalizedEmail, PasswordStr
from app.schemas.customer_user import E164MobileStr


class OTPRequest(BaseModel):
    """Payload to request a login OTP for a customer mobile number."""

    mobile: E164MobileStr


class OTPRequestResponse(BaseModel):
    """Generic response returned after requesting a customer login OTP."""

    message: str
    expires_in: int
    resend_after: int


class OTPVerifyRequest(BaseModel):
    """Payload to verify a 6-digit login OTP for a customer mobile number."""

    mobile: E164MobileStr
    otp: Annotated[str, StringConstraints(pattern=r"^\d{6}$")]


class CustomerTokenResponse(BaseModel):
    """Token response returned after successful customer OTP verification."""

    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    is_new_user: bool
    profile_completed: bool


class LoginRequest(BaseModel):
    """Credentials payload for password-based login."""

    email: NormalizedEmail
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    """Access and refresh token pair returned after authentication or refresh."""

    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"


class RefreshRequest(BaseModel):
    """Refresh token payload for obtaining a new token pair."""

    refresh_token: str = Field(min_length=1)


class LogoutRequest(BaseModel):
    """Logout payload with optional refresh token for full session revocation."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = None


class ChangePasswordRequest(BaseModel):
    """Payload for changing the authenticated user's password."""

    current_password: str = Field(min_length=1, max_length=128)
    new_password: PasswordStr


class MessageResponse(BaseModel):
    """Generic status message response."""

    message: str


class AuthMeResponse(BaseModel):
    """Current authenticated principal profile response."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    role: UserRole
    fullname: str | None
    email: EmailStr | None
    mobile: str | None
    properties: dict[str, Any]
    active: bool
    email_verified_status: bool
    created_at: datetime
    updated_at: datetime
