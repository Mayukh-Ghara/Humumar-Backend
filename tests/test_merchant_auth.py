import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import cast

import fakeredis
import pytest
from httpx import AsyncClient
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.phone import normalize_e164_mobile, resolve_identifier
from app.core.security import decode_token
from app.models.user_login_session import UserLoginSession
from app.schemas.auth import MerchantLoginRequest, OtpRequest, OtpVerifyRequest
from app.schemas.merchant_user import MerchantUserCreate
from app.services.base_user_service import ConflictError
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import (
    ConsoleOtpSender,
    OtpChannel,
    RedisOTPService,
    get_merchant_otp_sender,
)
from scripts.normalize_mobiles import plan_mobile_normalization
from tests.conftest import InMemoryAsyncSession


class CaptureOtpSender:
    """Test OtpSender double that records delivered OTPs in memory."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, OtpChannel, str]] = []

    async def send_otp(self, *, recipient: str, channel: OtpChannel, code: str) -> None:
        self.sent.append((recipient, channel, code))


@pytest.fixture
def capture_otp_sender(monkeypatch: pytest.MonkeyPatch) -> CaptureOtpSender:
    sender = CaptureOtpSender()
    monkeypatch.setattr(
        "app.api.v1.endpoints.auth.get_merchant_otp_sender",
        lambda: sender,
    )
    return sender


@pytest.fixture
def fixed_otp_code(monkeypatch: pytest.MonkeyPatch) -> str:
    import app.services.otp as otp_module

    monkeypatch.setattr(otp_module, "generate_otp_code", lambda: "654321")
    return "654321"


# ---------------------------------------------------------------------------
# Mobile normalization & identifier validation unit tests
# ---------------------------------------------------------------------------


def test_mobile_normalizer_variants_and_errors() -> None:
    expected = "+919876543210"
    for raw in (
        "+91 98765 43210",
        "+91-9876-543210",
        "+91 (987) 654-3210",
        "9876543210",
        "09876543210",
        " (987) 654-3210 ",
        "00919876543210",
    ):
        assert normalize_e164_mobile(raw) == expected

    assert normalize_e164_mobile(" +1 (415) 555-2671 ") == "+14155552671"

    for invalid in ("", "   ", "123", "abc9876543210", "+123456789012345678"):
        with pytest.raises(ValueError):
            normalize_e164_mobile(invalid)


def test_resolve_identifier_and_schema_422_validation() -> None:
    assert resolve_identifier("  Merchant@Example.COM ") == ("email", "merchant@example.com")
    assert resolve_identifier("09876543210") == ("mobile", "+919876543210")

    req = MerchantLoginRequest(identifier="  098765-43210 ", password="Password1")
    assert req.identifier == "+919876543210"
    assert req.remember_me is False

    # Backward-compatible aliases
    req_email = MerchantLoginRequest.model_validate(
        {"email": "A@B.com", "password": "Password1"}
    )
    assert req_email.identifier == "a@b.com"
    req_user = MerchantLoginRequest.model_validate(
        {"username": "9876543210", "password": "Password1"}
    )
    assert req_user.identifier == "+919876543210"

    for bad in ("", "not-an-email", "foo@", "123", "abc1234567"):
        with pytest.raises(ValidationError) as exc_info:
            OtpRequest(identifier=bad)
        assert "valid email address or mobile number" in str(exc_info.value)

        with pytest.raises(ValidationError):
            OtpVerifyRequest(identifier=bad, otp="123456")


async def test_registration_mobile_normalization_and_collision(
    fake_db: InMemoryAsyncSession,
) -> None:
    db = cast(AsyncSession, fake_db)
    created = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Indian Merchant",
            email="ind1@example.com",
            mobile="098765 43210",
            password="Password1",
        ),
    )
    assert created.mobile == "+919876543210"

    # Creating another merchant with another format of the same mobile triggers ConflictError
    for duplicate_format in ("9876543210", "+91-98765-43210", "(987) 654-3210"):
        with pytest.raises(ConflictError):
            await merchant_user_service.create(
                db,
                MerchantUserCreate(
                    fullname="Duplicate Merchant",
                    email=f"dup-{uuid.uuid4().hex[:6]}@example.com",
                    mobile=duplicate_format,
                    password="Password1",
                ),
            )


def test_mobile_migration_plan_detects_collisions() -> None:
    id1, id2, id3 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    plan = plan_mobile_normalization(
        [
            (id1, "+91 9876543210"),
            (id2, "09876543210"),
            (id3, "9811112222"),
        ]
    )
    assert plan.has_conflicts is True
    assert "+919876543210" in plan.collisions
    assert len(plan.collisions["+919876543210"]) == 2
    assert len(plan.updates) == 1
    assert plan.updates[0].normalized_mobile == "+919811112222"


# ---------------------------------------------------------------------------
# Merchant password login tests (email OR mobile, aliases, timing, lockout)
# ---------------------------------------------------------------------------


async def test_merchant_password_login_email_and_mobile_formats(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Mobile",
            email="Shop@Example.com",
            mobile="9876543210",
            password="Password1",
        ),
    )
    assert merchant.mobile == "+919876543210"

    # Login with email (identifier) and various mobile formats
    for identifier in (
        "SHOP@example.com",
        "+91 98765 43210",
        "9876543210",
        "09876543210",
        "(987) 654-3210",
    ):
        resp = await client.post(
            "/api/v1/auth/merchants/login",
            json={"identifier": identifier, "password": "Password1"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert set(body.keys()) == {"access_token", "refresh_token", "token_type"}
        assert body["token_type"] == "bearer"
        claims = decode_token(body["access_token"], expected_type="access")
        assert claims.sub == merchant.id
        assert claims.role == "merchant"
        assert claims.sid is not None

    # OAuth2 form login with mobile identifier + remember_me
    form_resp = await client.post(
        "/api/v1/auth/merchants/login",
        data={
            "username": "09876543210",
            "password": "Password1",
            "remember_me": "true",
        },
    )
    assert form_resp.status_code == 200
    assert len(fake_db._store[UserLoginSession]) == 6


async def test_merchant_password_login_failures_and_timing_path(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Active Merchant",
            email="active-m@example.com",
            mobile="9876500001",
            password="Password1",
            active=True,
        ),
    )
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Inactive Merchant",
            email="inactive-m@example.com",
            mobile="9876500002",
            password="Password1",
            active=False,
        ),
    )

    dummy_calls = 0
    import app.services.base_user_service as base_svc

    real_dummy = base_svc.verify_dummy_password

    def tracked_dummy(pwd: str) -> None:
        nonlocal dummy_calls
        dummy_calls += 1
        real_dummy(pwd)

    monkeypatch.setattr(base_svc, "verify_dummy_password", tracked_dummy)

    # Wrong password
    r_wrong = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "9876500001", "password": "WrongPassword1"},
    )
    assert r_wrong.status_code == 401
    assert r_wrong.json()["detail"] == "Invalid credentials"
    assert dummy_calls == 0

    # Unknown user triggers dummy-hash timing path
    r_unknown = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "9876599999", "password": "Password1"},
    )
    assert r_unknown.status_code == 401
    assert r_unknown.json()["detail"] == "Invalid credentials"
    assert dummy_calls == 1

    # Inactive user rejected with identical 401
    r_inactive = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "09876500002", "password": "Password1"},
    )
    assert r_inactive.status_code == 401
    assert r_inactive.json()["detail"] == "Invalid credentials"

    # Invalid identifier format returns 422
    r_bad_id = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "not-valid", "password": "Password1"},
    )
    assert r_bad_id.status_code == 422


async def test_merchant_password_login_lockout_and_429(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Lockout Merchant",
            email="lockout@example.com",
            mobile="9876500003",
            password="Password1",
        ),
    )
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS_PER_IDENTIFIER", 3)
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS_PER_IP", 10)
    monkeypatch.setattr(settings, "LOGIN_RATELIMIT_WINDOW_SECONDS", 120)

    for _ in range(3):
        resp = await client.post(
            "/api/v1/auth/merchants/login",
            json={"identifier": "9876500003", "password": "WrongPassword1"},
        )
        assert resp.status_code == 401

    # 4th attempt is locked out even with the correct password -> 429 + Retry-After
    locked = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "+91 9876500003", "password": "Password1"},
    )
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) > 0

    # Different identifier from same IP is still allowed (below IP cap)
    # and a different IP cap triggers IP lockout too
    monkeypatch.setattr(settings, "LOGIN_MAX_ATTEMPTS_PER_IP", 3)
    ip_locked = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "other@example.com", "password": "Password1"},
    )
    assert ip_locked.status_code == 429
    assert int(ip_locked.headers["Retry-After"]) > 0


# ---------------------------------------------------------------------------
# Remember me tests (1 day vs 7 days)
# ---------------------------------------------------------------------------


async def test_remember_me_controls_refresh_expiry_for_both_flows(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    capture_otp_sender: CaptureOtpSender,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Remember Merchant",
            email="remember@example.com",
            mobile="9876500004",
            password="Password1",
        ),
    )

    # Password login with remember_me=False (default) -> short refresh expiry (1 day)
    r_short = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "remember@example.com", "password": "Password1", "device_key": "d1"},
    )
    assert r_short.status_code == 200
    s1 = next(s for s in fake_db._store[UserLoginSession].values() if s.device_key == "d1")
    assert s1.remember_me is False
    delta1 = s1.expires_at - s1.login_time
    assert timedelta(hours=23) < delta1 <= timedelta(days=settings.REFRESH_TOKEN_SHORT_EXPIRE_DAYS)

    # Access token stays 15 minutes
    claims1 = decode_token(r_short.json()["access_token"], expected_type="access")
    assert timedelta(minutes=14) < (claims1.exp - claims1.iat) <= timedelta(minutes=15)

    # OTP login with remember_me=True -> long refresh expiry (7 days)
    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "9876500004"},
    )
    r_long = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={
            "identifier": "09876500004",
            "otp": fixed_otp_code,
            "device_key": "d2",
            "remember_me": True,
        },
    )
    assert r_long.status_code == 200
    s2 = next(s for s in fake_db._store[UserLoginSession].values() if s.device_key == "d2")
    assert s2.remember_me is True
    delta2 = s2.expires_at - s2.login_time
    long_days = timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    assert timedelta(days=6, hours=23) < delta2 <= long_days


# ---------------------------------------------------------------------------
# Merchant OTP request & sender tests
# ---------------------------------------------------------------------------


async def test_merchant_otp_request_enumeration_safe_cooldown_and_rate_limit(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_otp_sender: CaptureOtpSender,
    fixed_otp_code: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="OTP Merchant",
            email="otp-m@example.com",
            mobile="9876500005",
            password="Password1",
            active=True,
        ),
    )
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Inactive OTP Merchant",
            email="otp-inactive@example.com",
            mobile="9876500006",
            password="Password1",
            active=False,
        ),
    )

    # Existing active vs non-existing vs inactive return identical 200 bodies
    r_existing = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "otp-m@example.com"},
    )
    r_missing = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "nobody@example.com"},
    )
    r_inactive = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "otp-inactive@example.com"},
    )
    assert r_existing.status_code == 200
    assert r_existing.json() == r_missing.json() == r_inactive.json()
    assert r_existing.json()["message"] == "If an account exists, an OTP has been sent"

    # Only the active existing merchant actually received an OTP
    assert capture_otp_sender.sent == [("otp-m@example.com", "email", fixed_otp_code)]

    # Cooldown applies uniformly to both existing and non-existing identifiers
    r_cool_existing = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "otp-m@example.com"},
    )
    r_cool_missing = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "nobody@example.com"},
    )
    assert r_cool_existing.status_code == 429
    assert r_cool_missing.status_code == 429
    assert "Retry-After" in r_cool_existing.headers

    # Hourly per-identifier rate limit
    monkeypatch.setattr(settings, "MERCHANT_OTP_MAX_REQUESTS_PER_IDENTIFIER_PER_HOUR", 2)
    await fake_redis.delete("ratelimit:merchant_otp:cooldown:otp-m@example.com")
    r_second = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "otp-m@example.com"},
    )
    assert r_second.status_code == 200
    await fake_redis.delete("ratelimit:merchant_otp:cooldown:otp-m@example.com")
    r_third = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "otp-m@example.com"},
    )
    assert r_third.status_code == 429
    assert int(r_third.headers["Retry-After"]) > 0


async def test_console_otp_sender_disabled_in_production(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sender = ConsoleOtpSender(environment="development")
    with caplog.at_level(logging.INFO):
        await sender.send_otp(recipient="a@example.com", channel="email", code="123456")
    assert "123456" in caplog.text

    with pytest.raises(RuntimeError):
        ConsoleOtpSender(environment="production")

    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "MERCHANT_OTP_SENDER", "console")
    with pytest.raises(RuntimeError):
        get_merchant_otp_sender()


# ---------------------------------------------------------------------------
# Merchant OTP verify tests (email verification, expiry, attempts, concurrency)
# ---------------------------------------------------------------------------


async def test_merchant_otp_verify_email_sets_verified_and_single_use(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    capture_otp_sender: CaptureOtpSender,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Verify Email Merchant",
            email="verify-email@example.com",
            mobile="9876500007",
            password="Password1",
            email_verified_status=False,
        ),
    )

    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "verify-email@example.com"},
    )

    resp = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={
            "identifier": "VERIFY-EMAIL@example.com",
            "otp": fixed_otp_code,
            "device_key": "otp-device",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert set(body.keys()) == {"access_token", "refresh_token", "token_type"}
    assert body["token_type"] == "bearer"
    claims = decode_token(body["access_token"], expected_type="access")
    assert claims.sub == merchant.id
    assert claims.role == "merchant"
    assert len(fake_db._store[UserLoginSession]) == 1

    # Email verification status flipped to True
    updated = await merchant_user_service.get_by_id(db, merchant.id)
    assert updated is not None
    assert updated.email_verified_status is True

    # Reuse after success -> 401
    reuse = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={"identifier": "verify-email@example.com", "otp": fixed_otp_code},
    )
    assert reuse.status_code == 401
    assert reuse.json()["detail"] == "Invalid or expired OTP"


async def test_merchant_otp_verify_mobile_does_not_verify_email_and_attempt_exhaustion(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_otp_sender: CaptureOtpSender,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Verify Mobile Merchant",
            email="verify-mobile@example.com",
            mobile="9876500008",
            password="Password1",
            email_verified_status=False,
        ),
    )

    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "9876500008"},
    )
    assert capture_otp_sender.sent[-1] == ("+919876500008", "mobile", fixed_otp_code)

    # Wrong OTP 5 times -> exhausts and invalidates OTP
    for _ in range(settings.OTP_MAX_ATTEMPTS):
        bad = await client.post(
            "/api/v1/auth/merchants/otp/verify",
            json={"identifier": "09876500008", "otp": "000000"},
        )
        assert bad.status_code == 401
        assert bad.json()["detail"] == "Invalid or expired OTP"

    # Now even the correct OTP fails
    exhausted = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={"identifier": "+91 9876500008", "otp": fixed_otp_code},
    )
    assert exhausted.status_code == 401

    # Request a fresh OTP after cooldown expires and log in via mobile
    await fake_redis.delete("ratelimit:merchant_otp:cooldown:+919876500008")
    fresh_req = await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "+91-9876500008"},
    )
    assert fresh_req.status_code == 200
    ok = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={"identifier": "9876500008", "otp": fixed_otp_code},
    )
    assert ok.status_code == 200
    updated = await merchant_user_service.get_by_id(db, merchant.id)
    assert updated is not None
    assert updated.email_verified_status is False


async def test_merchant_otp_expired_and_replaced_by_new_request(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_otp_sender: CaptureOtpSender,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Expiry Merchant",
            email="expiry-m@example.com",
            mobile="9876500009",
            password="Password1",
        ),
    )

    codes = iter(["111111", "222222"])
    import app.services.otp as otp_module

    monkeypatch.setattr(otp_module, "generate_otp_code", lambda: next(codes))

    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "expiry-m@example.com"},
    )
    await fake_redis.delete("ratelimit:merchant_otp:cooldown:expiry-m@example.com")
    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "expiry-m@example.com"},
    )

    # First code was invalidated by second request
    r_old = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={"identifier": "expiry-m@example.com", "otp": "111111"},
    )
    assert r_old.status_code == 401

    # Simulate expiry of the second OTP
    otp_service = RedisOTPService(fake_redis)
    otp_key = otp_service._merchant_otp_key(merchant.id)
    import json

    raw = await fake_redis.get(otp_key)
    assert raw is not None
    payload = json.loads(raw)
    payload["expires_at"] = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    await fake_redis.set(otp_key, json.dumps(payload), ex=60)

    r_exp = await client.post(
        "/api/v1/auth/merchants/otp/verify",
        json={"identifier": "expiry-m@example.com", "otp": "222222"},
    )
    assert r_exp.status_code == 401
    assert r_exp.json()["detail"] == "Invalid or expired OTP"


async def test_merchant_otp_concurrent_verify_only_one_succeeds(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    capture_otp_sender: CaptureOtpSender,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Concurrent Merchant",
            email="concurrent@example.com",
            mobile="9876500010",
            password="Password1",
        ),
    )

    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "9876500010"},
    )

    async def attempt() -> int:
        resp = await client.post(
            "/api/v1/auth/merchants/otp/verify",
            json={"identifier": "9876500010", "otp": fixed_otp_code},
        )
        return resp.status_code

    statuses = await asyncio.gather(*(attempt() for _ in range(5)))
    assert statuses.count(200) == 1
    assert statuses.count(401) == 4
