import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
    model_validator,
)

from app.core.phone import resolve_identifier
from app.core.security import UserRole
from app.schemas.base_user import NormalizedEmail, PasswordStr
from app.schemas.customer_user import E164MobileStr

DeviceKeyStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=128),
]
SixDigitOtpStr = Annotated[str, StringConstraints(pattern=r"^\d{6}$")]


def validate_identifier(value: str) -> str:
    """Validate and normalize an email address or E.164 mobile identifier."""
    _, normalized = resolve_identifier(value)
    return normalized


NormalizedIdentifier = Annotated[str, AfterValidator(validate_identifier)]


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
    otp: SixDigitOtpStr
    device_key: DeviceKeyStr | None = None


class MerchantLoginRequest(BaseModel):
    """Credentials payload for merchant password login via email or mobile."""

    identifier: NormalizedIdentifier
    password: str = Field(min_length=1, max_length=128)
    device_key: DeviceKeyStr | None = None
    remember_me: bool = False

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_identifier_aliases(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("identifier") is None:
            alias = data.get("email") if data.get("email") is not None else data.get("username")
            if alias is not None:
                return {**data, "identifier": alias}
        return data


class OtpRequest(BaseModel):
    """Payload to request a login OTP for a merchant email or mobile number."""

    identifier: NormalizedIdentifier


class OtpVerifyRequest(BaseModel):
    """Payload to verify a 6-digit login OTP for a merchant email or mobile number."""

    identifier: NormalizedIdentifier
    otp: SixDigitOtpStr
    device_key: DeviceKeyStr | None = None
    remember_me: bool = False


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
    device_key: DeviceKeyStr | None = None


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
