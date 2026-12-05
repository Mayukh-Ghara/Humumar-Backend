import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat


def normalize_e164_mobile(value: str) -> str:
    """Validate and normalize a mobile number string to E.164 format."""
    cleaned = value.strip()
    if not cleaned.startswith("+"):
        raise ValueError("Mobile number must be in E.164 format starting with '+'")
    try:
        parsed = phonenumbers.parse(cleaned, None)
    except NumberParseException as exc:
        raise ValueError("Invalid mobile number") from exc

    if not phonenumbers.is_possible_number(parsed) or not phonenumbers.is_valid_number(parsed):
        raise ValueError("Invalid mobile number")

    return phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
