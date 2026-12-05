import hashlib
import hmac
import math
import secrets
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.phone import normalize_e164_mobile
from app.models.otp_challenge import OTPChallenge

CUSTOMER_LOGIN_PURPOSE = "customer_login"
CUSTOMER_DELETE_PURPOSE = "customer_delete"
_CONSOLE_ALLOWED_ENVIRONMENTS = frozenset({"development", "test"})


class OTPRateLimitError(Exception):
    """Raised when OTP resend cooldown or hourly rate limit is exceeded."""

    def __init__(self, retry_after: int, detail: str = "Too many OTP requests") -> None:
        super().__init__(detail)
        self.retry_after = max(1, retry_after)
        self.detail = detail


class OTPVerificationError(Exception):
    """Raised when an OTP challenge is missing, expired, exhausted, or mismatched."""


class SMSProvider(ABC):
    """Abstract interface for sending OTP codes via SMS."""

    @abstractmethod
    async def send_otp(self, mobile: str, code: str) -> None:
        """Send a one-time passcode to the normalized E.164 mobile number."""


class ConsoleSMSProvider(SMSProvider):
    """Development/test SMS provider that prints OTP codes to stdout."""

    def __init__(self, environment: str | None = None) -> None:
        env = (environment or settings.ENVIRONMENT).strip().lower()
        if env not in _CONSOLE_ALLOWED_ENVIRONMENTS:
            raise RuntimeError(
                "ConsoleSMSProvider cannot start outside 'development' or 'test' environments"
            )

    async def send_otp(self, mobile: str, code: str) -> None:
        print(f"[DEV SMS] OTP for {mobile}: {code}")


class TwilioSMSProvider(SMSProvider):
    """Placeholder SMS provider for Twilio integration."""

    async def send_otp(self, mobile: str, code: str) -> None:
        # TODO: Integrate Twilio Programmable Messaging / Verify SDK here using env credentials.
        raise NotImplementedError("TwilioSMSProvider is not configured yet")


class MSG91SMSProvider(SMSProvider):
    """Placeholder SMS provider for MSG91 integration."""

    async def send_otp(self, mobile: str, code: str) -> None:
        # TODO: Integrate MSG91 OTP HTTP API here using env credentials.
        raise NotImplementedError("MSG91SMSProvider is not configured yet")


def get_sms_provider() -> SMSProvider:
    """Instantiate the configured SMS provider and enforce environment safety rules."""
    provider_name = settings.SMS_PROVIDER.strip().lower()
    if provider_name == "console":
        return ConsoleSMSProvider(settings.ENVIRONMENT)
    if provider_name == "twilio":
        return TwilioSMSProvider()
    if provider_name == "msg91":
        return MSG91SMSProvider()
    raise RuntimeError(f"Unsupported SMS_PROVIDER configured: {settings.SMS_PROVIDER!r}")


def generate_otp_code() -> str:
    """Generate a cryptographically random 6-digit OTP code."""
    return f"{secrets.randbelow(1_000_000):06d}"


def compute_otp_hmac(mobile: str, code: str) -> str:
    """Compute HMAC-SHA256 hex digest of (mobile + code) using OTP_HMAC_SECRET."""
    key = settings.OTP_HMAC_SECRET.encode("utf-8")
    message = f"{mobile}{code}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_otp_hmac(mobile: str, code: str, expected_hash: str) -> bool:
    """Compare a candidate OTP code against its stored HMAC digest in constant time."""
    candidate_hash = compute_otp_hmac(mobile, code)
    return hmac.compare_digest(candidate_hash, expected_hash)


async def _enforce_rate_limits(
    db: AsyncSession,
    *,
    mobile: str,
    purpose: str,
    ip_address: str | None,
    now: datetime,
) -> None:
    """Enforce per-IP hourly, per-mobile hourly, and per-mobile cooldown limits."""
    one_hour_ago = now - timedelta(hours=1)

    if ip_address is not None:
        ip_stmt = (
            select(OTPChallenge)
            .where(
                OTPChallenge.ip_address == ip_address,
                OTPChallenge.created_at >= one_hour_ago,
            )
            .order_by(OTPChallenge.created_at.asc())
        )
        ip_challenges = list((await db.scalars(ip_stmt)).all())
        if len(ip_challenges) >= settings.OTP_MAX_REQUESTS_PER_IP_PER_HOUR:
            oldest = ip_challenges[0]
            retry_after = math.ceil((oldest.created_at + timedelta(hours=1) - now).total_seconds())
            raise OTPRateLimitError(retry_after=retry_after)

    mobile_stmt = (
        select(OTPChallenge)
        .where(
            OTPChallenge.mobile == mobile,
            OTPChallenge.purpose == purpose,
            OTPChallenge.created_at >= one_hour_ago,
        )
        .order_by(OTPChallenge.created_at.asc())
    )
    mobile_challenges = list((await db.scalars(mobile_stmt)).all())

    if len(mobile_challenges) >= settings.OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR:
        oldest = mobile_challenges[0]
        retry_after = math.ceil((oldest.created_at + timedelta(hours=1) - now).total_seconds())
        raise OTPRateLimitError(retry_after=retry_after)

    latest = mobile_challenges[-1] if mobile_challenges else None
    if latest is None:
        latest_stmt = (
            select(OTPChallenge)
            .where(
                OTPChallenge.mobile == mobile,
                OTPChallenge.purpose == purpose,
            )
            .order_by(OTPChallenge.created_at.desc())
            .limit(1)
        )
        latest = await db.scalar(latest_stmt)

    if latest is not None:
        cooldown_until = latest.created_at + timedelta(
            seconds=settings.OTP_RESEND_COOLDOWN_SECONDS
        )
        if cooldown_until > now:
            retry_after = math.ceil((cooldown_until - now).total_seconds())
            raise OTPRateLimitError(retry_after=retry_after)


async def _request_otp_challenge(
    db: AsyncSession,
    *,
    mobile: str,
    purpose: str,
    ip_address: str | None,
    sms_provider: SMSProvider,
    send_sms: bool = True,
) -> OTPChallenge:
    """Create a fresh OTP challenge for the given purpose and send it when eligible."""
    normalized_mobile = normalize_e164_mobile(mobile)
    now = datetime.now(UTC)

    await _enforce_rate_limits(
        db,
        mobile=normalized_mobile,
        purpose=purpose,
        ip_address=ip_address,
        now=now,
    )

    # Invalidate any prior unconsumed challenges for this mobile and purpose.
    invalidate_stmt = (
        update(OTPChallenge)
        .where(
            OTPChallenge.mobile == normalized_mobile,
            OTPChallenge.purpose == purpose,
            OTPChallenge.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )
    await db.execute(invalidate_stmt)

    code = generate_otp_code()
    challenge = OTPChallenge(
        mobile=normalized_mobile,
        code_hash=compute_otp_hmac(normalized_mobile, code),
        purpose=purpose,
        expires_at=now + timedelta(minutes=settings.OTP_EXPIRE_MINUTES),
        attempts=0,
        consumed_at=None if send_sms else now,
        ip_address=ip_address,
        created_at=now,
    )
    db.add(challenge)
    await db.commit()
    await db.refresh(challenge)

    if send_sms:
        await sms_provider.send_otp(normalized_mobile, code)

    return challenge


async def _verify_otp_challenge(
    db: AsyncSession,
    *,
    mobile: str,
    purpose: str,
    code: str,
) -> OTPChallenge:
    """Validate and consume the latest active OTP challenge for the given mobile and purpose."""
    normalized_mobile = normalize_e164_mobile(mobile)
    now = datetime.now(UTC)

    stmt = (
        select(OTPChallenge)
        .where(
            OTPChallenge.mobile == normalized_mobile,
            OTPChallenge.purpose == purpose,
            OTPChallenge.consumed_at.is_(None),
        )
        .order_by(OTPChallenge.created_at.desc())
        .limit(1)
    )
    challenge = await db.scalar(stmt)
    if challenge is None:
        raise OTPVerificationError("Invalid or expired OTP")

    if challenge.expires_at <= now or challenge.attempts >= settings.OTP_MAX_ATTEMPTS:
        challenge.consumed_at = now
        await db.commit()
        raise OTPVerificationError("Invalid or expired OTP")

    if not verify_otp_hmac(normalized_mobile, code, challenge.code_hash):
        challenge.attempts += 1
        if challenge.attempts >= settings.OTP_MAX_ATTEMPTS:
            challenge.consumed_at = now
        await db.commit()
        raise OTPVerificationError("Invalid or expired OTP")

    challenge.consumed_at = now
    await db.commit()
    await db.refresh(challenge)
    return challenge


async def request_login_otp(
    db: AsyncSession,
    *,
    mobile: str,
    ip_address: str | None,
    sms_provider: SMSProvider,
    send_sms: bool = True,
) -> OTPChallenge:
    """Create a fresh OTP challenge for customer login and send it when eligible."""
    return await _request_otp_challenge(
        db,
        mobile=mobile,
        purpose=CUSTOMER_LOGIN_PURPOSE,
        ip_address=ip_address,
        sms_provider=sms_provider,
        send_sms=send_sms,
    )


async def verify_login_otp(
    db: AsyncSession,
    *,
    mobile: str,
    code: str,
) -> OTPChallenge:
    """Validate and consume the latest active OTP challenge for customer login."""
    return await _verify_otp_challenge(
        db,
        mobile=mobile,
        purpose=CUSTOMER_LOGIN_PURPOSE,
        code=code,
    )


async def request_delete_otp(
    db: AsyncSession,
    *,
    mobile: str,
    ip_address: str | None,
    sms_provider: SMSProvider,
) -> OTPChallenge:
    """Create a fresh OTP challenge for customer account deletion and send it."""
    return await _request_otp_challenge(
        db,
        mobile=mobile,
        purpose=CUSTOMER_DELETE_PURPOSE,
        ip_address=ip_address,
        sms_provider=sms_provider,
        send_sms=True,
    )


async def verify_delete_otp(
    db: AsyncSession,
    *,
    mobile: str,
    code: str,
) -> OTPChallenge:
    """Validate and consume the latest active OTP challenge for customer deletion."""
    return await _verify_otp_challenge(
        db,
        mobile=mobile,
        purpose=CUSTOMER_DELETE_PURPOSE,
        code=code,
    )


async def cleanup_expired_otp_challenges(
    db: AsyncSession,
    *,
    retention_hours: int = 24,
) -> int:
    """Delete old expired/consumed OTP challenges while preserving the 1-hour rate window."""
    now = datetime.now(UTC)
    cutoff = now - timedelta(hours=max(1, retention_hours))
    stmt = delete(OTPChallenge).where(
        OTPChallenge.created_at < cutoff,
        (OTPChallenge.expires_at < now) | OTPChallenge.consumed_at.is_not(None),
    )
    result = await db.execute(stmt)
    await db.commit()
    return int(result.rowcount or 0)  # type: ignore[attr-defined]
