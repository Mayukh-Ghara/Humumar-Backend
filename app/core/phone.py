import re
from typing import Literal

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat
from pydantic import EmailStr, TypeAdapter, ValidationError

from app.core.config import settings

_MOBILE_STRIP_RE = re.compile(r"[\s\-()]+")
_E164_CANDIDATE_RE = re.compile(r"^\+?\d+$")
_INDIAN_MOBILE_RE = re.compile(r"^\+91[6-9]\d{9}$")
_EMAIL_ADAPTER = TypeAdapter(EmailStr)

IdentifierType = Literal["email", "mobile"]


def normalize_e164_mobile(value: str, *, default_region: str | None = None) -> str:
    """Strip spaces/dashes/brackets and normalize a mobile number to E.164.

    Assumes ``settings.DEFAULT_PHONE_REGION`` (``"IN"`` / ``+91``) when no
    country code is provided.
    """
    cleaned = _MOBILE_STRIP_RE.sub("", value.strip())
    if not cleaned or not _E164_CANDIDATE_RE.match(cleaned):
        raise ValueError("Invalid mobile number")

    region = default_region or settings.DEFAULT_PHONE_REGION
    try:
        parsed = phonenumbers.parse(cleaned, None if cleaned.startswith("+") else region)
    except NumberParseException as exc:
        raise ValueError("Invalid mobile number") from exc

    if not phonenumbers.is_possible_number(parsed) or not phonenumbers.is_valid_number(parsed):
        raise ValueError("Invalid mobile number")

    return phonenumbers.format_number(parsed, PhoneNumberFormat.E164)


def normalize_indian_mobile(value: str) -> str:
    """Validate and normalize a +91 10-digit Indian mobile number starting with 6-9."""
    normalized = normalize_e164_mobile(value, default_region="IN")
    if not _INDIAN_MOBILE_RE.match(normalized):
        raise ValueError(
            "Mobile number must be a valid +91 10-digit Indian mobile number starting with 6-9"
        )
    return normalized


def resolve_identifier(value: str) -> tuple[IdentifierType, str]:
    """Classify and normalize an email or mobile login identifier.

    Returns ``("email", normalized_email)`` if ``value`` contains ``"@"``,
    otherwise ``("mobile", normalized_e164_mobile)``.
    """
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Identifier must be a valid email address or mobile number")

    if "@" in cleaned:
        try:
            validated = _EMAIL_ADAPTER.validate_python(cleaned)
        except ValidationError as exc:
            raise ValueError("Identifier must be a valid email address or mobile number") from exc
        return "email", str(validated).strip().lower()

    try:
        normalized_mobile = normalize_e164_mobile(cleaned)
    except ValueError as exc:
        raise ValueError("Identifier must be a valid email address or mobile number") from exc
    return "mobile", normalized_mobile
