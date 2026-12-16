from datetime import UTC, datetime, timedelta

import fakeredis
import pytest

from app.core.config import settings
from app.services.otp import (
    CUSTOMER_DELETE_PURPOSE,
    CUSTOMER_LOGIN_PURPOSE,
    OTPRateLimitError,
    OTPVerificationError,
    RedisOTPService,
    compute_otp_hmac,
)


class CaptureSMSProvider:
    """SMS provider that captures sent codes instead of sending them."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    async def send_otp(self, mobile: str, code: str) -> None:
        self.sent.append((mobile, code))


@pytest.fixture
def otp_service(fake_redis: fakeredis.FakeAsyncRedis) -> RedisOTPService:
    return RedisOTPService(redis=fake_redis)


async def test_request_and_verify_otp_success(
    otp_service: RedisOTPService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.services.otp.generate_otp_code", lambda: "123456")
    sms = CaptureSMSProvider()

    result = await otp_service.request_login_otp(
        mobile="+14155551000",
        ip_address="127.0.0.1",
        sms_provider=sms,
    )

    assert result == {"mobile": "+14155551000", "purpose": CUSTOMER_LOGIN_PURPOSE}
    assert sms.sent == [("+14155551000", "123456")]

    assert await otp_service.verify_login_otp(mobile="+14155551000", code="123456") is True


async def test_verify_wrong_code_increments_attempts_then_blocks(
    otp_service: RedisOTPService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.services.otp.generate_otp_code", lambda: "123456")

    await otp_service.request_login_otp(mobile="+14155551001", sms_provider=None, send_sms=False)

    # First wrong attempt
    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile="+14155551001", code="000000")

    # Second wrong attempt
    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile="+14155551001", code="000000")

    # Third wrong attempt (max = 5, so still not blocked yet)
    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile="+14155551001", code="000000")

    # Fourth wrong attempt
    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile="+14155551001", code="000000")

    # Fifth wrong attempt reaches max -> consumed and blocked
    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile="+14155551001", code="000000")

    # Now the OTP is consumed; correct code also fails
    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile="+14155551001", code="123456")


async def test_verify_expired_otp_fails(otp_service: RedisOTPService) -> None:
    mobile = "+14155551002"
    purpose = CUSTOMER_LOGIN_PURPOSE
    code = "654321"
    code_hash = compute_otp_hmac(mobile, code)
    expired_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()

    import json

    await otp_service.redis.set(
        otp_service._otp_key(mobile, purpose),
        json.dumps(
            {
                "code_hash": code_hash,
                "attempts": 0,
                "expires_at": expired_at,
                "consumed_at": None,
                "created_at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
                "purpose": purpose,
            }
        ),
        ex=settings.REDIS_OTP_TTL_SECONDS,
    )

    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile=mobile, code=code)


async def test_verify_consumed_otp_fails(otp_service: RedisOTPService) -> None:
    mobile = "+14155551003"
    purpose = CUSTOMER_LOGIN_PURPOSE
    code = "111111"
    code_hash = compute_otp_hmac(mobile, code)
    now = datetime.now(UTC)

    import json

    await otp_service.redis.set(
        otp_service._otp_key(mobile, purpose),
        json.dumps(
            {
                "code_hash": code_hash,
                "attempts": 0,
                "expires_at": (now + timedelta(minutes=5)).isoformat(),
                "consumed_at": now.isoformat(),
                "created_at": now.isoformat(),
                "purpose": purpose,
            }
        ),
        ex=settings.REDIS_OTP_TTL_SECONDS,
    )

    with pytest.raises(OTPVerificationError):
        await otp_service.verify_login_otp(mobile=mobile, code=code)


async def test_rate_limiting_otp_requests_per_hour(
    otp_service: RedisOTPService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.services.otp.generate_otp_code", lambda: "123456")
    sms = CaptureSMSProvider()
    mobile = "+14155551004"
    purpose = CUSTOMER_LOGIN_PURPOSE

    max_requests = settings.OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR
    for _ in range(max_requests):
        await otp_service.request_login_otp(
            mobile=mobile, ip_address="127.0.0.1", sms_provider=sms
        )
        # Clear cooldown so the next request tests the hourly limit, not cooldown
        await otp_service.redis.delete(otp_service._cooldown_key(mobile, purpose))

    # Next request should be rate limited by the hourly cap
    with pytest.raises(OTPRateLimitError) as exc:
        await otp_service.request_login_otp(
            mobile=mobile, ip_address="127.0.0.1", sms_provider=sms
        )
    assert exc.value.retry_after > 0


async def test_resend_cooldown(
    otp_service: RedisOTPService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.services.otp.generate_otp_code", lambda: "123456")
    sms = CaptureSMSProvider()
    mobile = "+14155551005"

    await otp_service.request_login_otp(mobile=mobile, sms_provider=sms)

    # Immediate resend should be blocked by cooldown
    with pytest.raises(OTPRateLimitError) as exc:
        await otp_service.request_login_otp(mobile=mobile, sms_provider=sms)
    assert exc.value.retry_after > 0
    assert "wait" in exc.value.detail.lower() or "too many" in exc.value.detail.lower()


async def test_rate_limiting_login_attempts_per_ip(otp_service: RedisOTPService) -> None:
    ip = "10.0.0.1"
    max_attempts = settings.LOGIN_MAX_ATTEMPTS_PER_IP

    for _ in range(max_attempts):
        await otp_service.record_failed_login(ip_address=ip, mobile=None)

    with pytest.raises(OTPRateLimitError) as exc:
        await otp_service.check_login_rate_limit(ip_address=ip, mobile=None)
    assert exc.value.retry_after > 0


async def test_rate_limiting_login_attempts_per_mobile(otp_service: RedisOTPService) -> None:
    mobile = "+14155551006"
    max_attempts = settings.LOGIN_MAX_ATTEMPTS_PER_MOBILE

    for _ in range(max_attempts):
        await otp_service.record_failed_login(ip_address=None, mobile=mobile)

    with pytest.raises(OTPRateLimitError) as exc:
        await otp_service.check_login_rate_limit(ip_address=None, mobile=mobile)
    assert exc.value.retry_after > 0


async def test_clear_login_attempts_on_success(otp_service: RedisOTPService) -> None:
    ip = "10.0.0.2"
    mobile = "+14155551007"

    # Record some failures
    await otp_service.record_failed_login(ip_address=ip, mobile=mobile)
    await otp_service.record_failed_login(ip_address=ip, mobile=mobile)

    # Verify they're tracked
    ip_key = otp_service._login_ip_key(ip)
    mobile_key = otp_service._login_mobile_key(mobile)
    assert await otp_service.redis.get(ip_key) == "2"
    assert await otp_service.redis.get(mobile_key) == "2"

    # Clear them
    await otp_service.clear_login_attempts(ip_address=ip, mobile=mobile)
    assert await otp_service.redis.get(ip_key) is None
    assert await otp_service.redis.get(mobile_key) is None


async def test_blocklist_jti(otp_service: RedisOTPService) -> None:
    jti = "some-jti-uuid"
    ttl = 300

    assert await otp_service.is_token_blocklisted(jti=jti) is False

    await otp_service.block_token(jti=jti, ttl_seconds=ttl)
    assert await otp_service.is_token_blocklisted(jti=jti) is True

    # Different JTI is not blocklisted
    assert await otp_service.is_token_blocklisted(jti="other-jti") is False


async def test_delete_otp_purpose(
    otp_service: RedisOTPService, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.services.otp.generate_otp_code", lambda: "777777")
    sms = CaptureSMSProvider()

    result = await otp_service.request_delete_otp(
        mobile="+14155551008",
        ip_address="127.0.0.1",
        sms_provider=sms,
    )
    assert result["purpose"] == CUSTOMER_DELETE_PURPOSE
    assert sms.sent == [("+14155551008", "777777")]

    assert await otp_service.verify_delete_otp(mobile="+14155551008", code="777777") is True


async def test_mobile_normalized_to_e164(
    otp_service: RedisOTPService, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.services.otp.generate_otp_code", lambda: "123456")
    sms = CaptureSMSProvider()

    # Input without leading + should be normalized/rejected
    with pytest.raises(ValueError):
        await otp_service.request_login_otp(
            mobile="14155551009",  # missing +
            sms_provider=sms,
        )
