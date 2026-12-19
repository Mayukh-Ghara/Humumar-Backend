import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

from app.core.digipin import (
    INDIA_MAX_LAT,
    INDIA_MIN_LAT,
    digipin_matches_coordinates,
    encode_digipin,
    normalize_digipin,
    validate_india_coordinates,
)
from app.core.phone import normalize_indian_mobile
from app.models.shop import ShopCategory
from app.schemas.auth import DeviceKeyStr, SixDigitOtpStr, TokenResponse
from app.schemas.base_user import NormalizedEmail
from app.schemas.merchant_user import MerchantUserResponse


def _sanitize_text(
    value: str,
    *,
    field_name: str,
    min_len: int,
    max_len: int,
    allow_newlines: bool = False,
) -> str:
    cleaned = value.strip()
    for ch in cleaned:
        code = ord(ch)
        if code == 127 or (code < 32 and not (allow_newlines and ch in ("\n", "\r", "\t"))):
            raise ValueError(f"{field_name} contains invalid control characters")
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise ValueError(f"{field_name} must be between {min_len} and {max_len} characters")
    return cleaned


def _validate_registration_password(value: str) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Password contains invalid control characters")
    if not 6 <= len(value) <= 128:
        raise ValueError("Password must be between 6 and 128 characters long")
    return value


IndianMobileStr = Annotated[str, AfterValidator(normalize_indian_mobile)]
RegPasswordStr = Annotated[str, AfterValidator(_validate_registration_password)]


class MobileAvailabilityRequest(BaseModel):
    """Payload to check whether an Indian mobile number is available for registration."""

    mobile: IndianMobileStr


class MobileAvailabilityResponse(BaseModel):
    """Availability result for a candidate merchant mobile number."""

    available: bool


class RegistrationOtpRequest(BaseModel):
    """Payload to request a merchant registration SMS OTP."""

    mobile: IndianMobileStr
    captcha_token: str | None = None


class RegistrationOtpRequestResponse(BaseModel):
    """Response returned after sending a registration OTP."""

    expires_in: int
    resend_after: int


class RegistrationOtpVerifyRequest(BaseModel):
    """Payload to verify a merchant registration OTP and obtain a mobile proof token."""

    mobile: IndianMobileStr
    otp: SixDigitOtpStr


class RegistrationOtpVerifyResponse(BaseModel):
    """Short-lived proof token returned after verifying a registration mobile OTP."""

    mobile_proof_token: str
    expires_in: int


class ShopImageUploadResponse(BaseModel):
    """Response returned after uploading a shop image."""

    url: str


class MerchantPersonalInput(BaseModel):
    """Personal account section of merchant registration."""

    fullname: str
    mobile: IndianMobileStr
    email: NormalizedEmail | None = None
    password: RegPasswordStr
    confirm_password: str

    @field_validator("fullname")
    @classmethod
    def validate_fullname(cls, v: str) -> str:
        return _sanitize_text(v, field_name="fullname", min_len=1, max_len=255)

    @field_validator("email", mode="before")
    @classmethod
    def empty_email_to_none(cls, v: Any) -> Any:
        if isinstance(v, str) and not v.strip():
            return None
        return v

    @field_validator("confirm_password")
    @classmethod
    def passwords_match(cls, v: str, info: ValidationInfo) -> str:
        password = info.data.get("password")
        if password is not None and v != password:
            raise ValueError("confirm_password must match password")
        return v


class MerchantShopInput(BaseModel):
    """Shop details section of merchant registration."""

    name: str
    category: ShopCategory
    description: str | None = None
    logo_url: str | None = None
    image_url: str | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        return _sanitize_text(v, field_name="name", min_len=1, max_len=150)

    @field_validator("description")
    @classmethod
    def validate_description(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = _sanitize_text(
            v,
            field_name="description",
            min_len=0,
            max_len=2000,
            allow_newlines=True,
        )
        return cleaned or None

    @field_validator("logo_url", "image_url")
    @classmethod
    def validate_image_url(cls, v: str | None, info: ValidationInfo) -> str | None:
        if v is None:
            return None
        cleaned = _sanitize_text(
            v,
            field_name=info.field_name or "url",
            min_len=0,
            max_len=500,
        )
        return cleaned or None


class MerchantAddressInput(BaseModel):
    """Shop address section of merchant registration."""

    state: str
    district: str
    city: str
    locality: str
    pincode: int = Field(ge=100000, le=999999)
    landmark: str | None = None
    digipin: str | None = None
    latitude: float | None = None
    longitude: float | None = None

    @field_validator("state", "district")
    @classmethod
    def validate_region_field(cls, v: str, info: ValidationInfo) -> str:
        return _sanitize_text(v, field_name=info.field_name or "field", min_len=1, max_len=100)

    @field_validator("city", "locality")
    @classmethod
    def validate_place_field(cls, v: str, info: ValidationInfo) -> str:
        return _sanitize_text(v, field_name=info.field_name or "field", min_len=1, max_len=150)

    @field_validator("landmark")
    @classmethod
    def validate_landmark(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = _sanitize_text(v, field_name="landmark", min_len=0, max_len=255)
        return cleaned or None

    @field_validator("digipin")
    @classmethod
    def validate_digipin_format(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        return normalize_digipin(v)

    @field_validator("latitude")
    @classmethod
    def validate_latitude_bounds(cls, v: float | None) -> float | None:
        if v is not None and not (INDIA_MIN_LAT <= v <= INDIA_MAX_LAT):
            raise ValueError(f"Latitude must be within India ({INDIA_MIN_LAT} to {INDIA_MAX_LAT})")
        return v

    @field_validator("longitude")
    @classmethod
    def validate_coordinates_pair(cls, v: float | None, info: ValidationInfo) -> float | None:
        lat = info.data.get("latitude")
        if (lat is None) != (v is None):
            raise ValueError("Both latitude and longitude must be provided together")
        if lat is not None and v is not None:
            validate_india_coordinates(lat, v)
        return v

    @model_validator(mode="after")
    def validate_latitude_pair_and_digipin(self) -> "MerchantAddressInput":
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("Both latitude and longitude must be provided together")
        if self.latitude is not None and self.longitude is not None:
            validate_india_coordinates(self.latitude, self.longitude)
            if self.digipin is None:
                self.digipin = encode_digipin(self.latitude, self.longitude)
            elif not digipin_matches_coordinates(self.digipin, self.latitude, self.longitude):
                raise ValueError("digipin does not match the provided latitude and longitude")
        return self


class MerchantRegisterRequest(BaseModel):
    """Nested payload for completing merchant registration."""

    mobile_proof_token: str
    personal: MerchantPersonalInput
    shop: MerchantShopInput
    address: MerchantAddressInput
    device_key: DeviceKeyStr | None = None
    remember_me: bool = False

    @field_validator("mobile_proof_token")
    @classmethod
    def validate_proof_token(cls, v: str) -> str:
        return _sanitize_text(v, field_name="mobile_proof_token", min_len=1, max_len=256)


class ShopResponse(BaseModel):
    """API response schema for a registered shop."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: int
    merchant_user_id: uuid.UUID
    address_id: int
    name: str
    category: ShopCategory = Field(validation_alias="shop_category")
    description: str | None
    logo_url: str | None
    image_url: str | None
    properties: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class MerchantRegisterResponse(BaseModel):
    """Response returned after successful merchant registration."""

    merchant: MerchantUserResponse
    shop: ShopResponse
    tokens: TokenResponse
