from datetime import UTC, date, datetime, timedelta
from typing import cast
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.auth import get_sms_provider_dep
from app.core.config import settings
from app.core.security import create_access_token, decode_token
from app.main import app as fastapi_app
from app.models.customer_user import CustomerUser
from app.models.otp_challenge import OTPChallenge
from app.schemas.customer_user import (
    CustomerUserCreate,
    CustomerUserUpdate,
)
from app.schemas.merchant_user import MerchantUserCreate
from app.schemas.zone_admin import ZoneAdminCreate
from app.services.base_user_service import BaseUserCRUD
from app.services.customer_user_service import customer_user_service
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import (
    ConsoleSMSProvider,
    MSG91SMSProvider,
    SMSProvider,
    TwilioSMSProvider,
    cleanup_expired_otp_challenges,
    compute_otp_hmac,
    get_sms_provider,
)
from app.services.zone_admin_service import zone_admin_service
from tests.conftest import InMemoryAsyncSession


class SpySMSProvider(SMSProvider):
    """Test SMS provider capturing OTP deliveries in memory."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    async def send_otp(self, mobile: str, code: str) -> None:
        self.sent.append((mobile, code))


@pytest.fixture
def spy_sms() -> SpySMSProvider:
    provider = SpySMSProvider()
    fastapi_app.dependency_overrides[get_sms_provider_dep] = lambda: provider
    return provider


def test_sms_provider_environment_safety(monkeypatch: pytest.MonkeyPatch) -> None:
    ConsoleSMSProvider("development")
    ConsoleSMSProvider("test")

    with pytest.raises(RuntimeError):
        ConsoleSMSProvider("production")
    with pytest.raises(RuntimeError):
        ConsoleSMSProvider("staging")

    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "SMS_PROVIDER", "console")
    with pytest.raises(RuntimeError):
        get_sms_provider()

    monkeypatch.setattr(settings, "SMS_PROVIDER", "twilio")
    assert isinstance(get_sms_provider(), TwilioSMSProvider)

    monkeypatch.setattr(settings, "SMS_PROVIDER", "msg91")
    assert isinstance(get_sms_provider(), MSG91SMSProvider)


async def test_otp_request_verify_new_user_and_profile_completion_flow(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    spy_sms: SpySMSProvider,
) -> None:
    # Invalid mobile rejected with 422
    bad_mobile = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": "9876543210"},
    )
    assert bad_mobile.status_code == 422

    # Request OTP with spaced number -> normalized to E.164
    req_resp = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": " +91 98765 43210 "},
    )
    assert req_resp.status_code == 200
    assert req_resp.json()["expires_in"] == settings.OTP_EXPIRE_MINUTES * 60
    assert req_resp.json()["resend_after"] == settings.OTP_RESEND_COOLDOWN_SECONDS
    assert len(spy_sms.sent) == 1
    sent_mobile, sent_code = spy_sms.sent[0]
    assert sent_mobile == "+919876543210"
    assert len(sent_code) == 6 and sent_code.isdigit()

    # Plaintext OTP is never stored in DB; only HMAC-SHA256
    db = cast(AsyncSession, fake_db)
    challenge = await db.scalar(select(OTPChallenge))
    assert challenge is not None
    assert challenge.code_hash != sent_code
    assert challenge.code_hash == compute_otp_hmac("+919876543210", sent_code)

    # Verify OTP -> creates new customer with mobile_verified_status=True
    verify_resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+919876543210", "otp": sent_code},
    )
    assert verify_resp.status_code == 200
    token_data = verify_resp.json()
    assert token_data["token_type"] == "bearer"
    assert token_data["is_new_user"] is True
    assert token_data["profile_completed"] is False
    claims = decode_token(token_data["access_token"], expected_type="access")
    assert claims.role == "customer"

    cust_headers = {"Authorization": f"Bearer {token_data['access_token']}"}

    # Single-use: verifying the same OTP again fails
    reuse_resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+919876543210", "otp": sent_code},
    )
    assert reuse_resp.status_code == 401
    assert reuse_resp.json()["detail"] == "Invalid or expired OTP"

    # GET /customers/me returns incomplete profile
    me_resp = await client.get("/api/v1/customers/me", headers=cust_headers)
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["mobile"] == "+919876543210"
    assert me_data["mobile_verified_status"] is True
    assert me_data["profile_completed"] is False
    assert me_data["profile_completed_at"] is None
    assert "password_hash" not in me_data

    # Partial profile update (fullname only) -> still incomplete
    p1 = await client.patch(
        "/api/v1/customers/me/profile",
        json={"fullname": "  Priya Sharma  "},
        headers=cust_headers,
    )
    assert p1.status_code == 200
    assert p1.json()["fullname"] == "Priya Sharma"
    assert p1.json()["profile_completed"] is False

    # Complete remaining fields + email -> sets profile_completed_at server-side
    p2 = await client.patch(
        "/api/v1/customers/me/profile",
        json={
            "date_of_birth": "1998-05-14",
            "gender": "female",
            "email": "Priya.Sharma@Example.com",
        },
        headers=cust_headers,
    )
    assert p2.status_code == 200
    p2_data = p2.json()
    assert p2_data["email"] == "priya.sharma@example.com"
    assert p2_data["email_verified_status"] is False
    assert p2_data["profile_completed"] is True
    completed_at = p2_data["profile_completed_at"]
    assert completed_at is not None

    # Subsequent update preserves the original profile_completed_at
    p3 = await client.patch(
        "/api/v1/customers/me/profile",
        json={"fullname": "Priya S."},
        headers=cust_headers,
    )
    assert p3.status_code == 200
    assert p3.json()["profile_completed_at"] == completed_at

    # Refresh token continues working via /api/v1/auth/refresh
    refresh_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": token_data["refresh_token"]},
    )
    assert refresh_resp.status_code == 200
    assert (
        decode_token(refresh_resp.json()["access_token"], expected_type="access").role
        == "customer"
    )


async def test_otp_security_rules_cooldown_rate_limits_attempts_and_inactive(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    spy_sms: SpySMSProvider,
) -> None:
    db = cast(AsyncSession, fake_db)
    # Existing migrated customer with mobile_verified_status=False
    migrated = await customer_user_service.create(
        db,
        CustomerUserCreate(
            fullname="Migrated User",
            email="migrated@example.com",
            mobile="+14155552671",
            mobile_verified_status=False,
        ),
    )

    # 1) Resend cooldown enforced with 429 + Retry-After
    r1 = await client.post("/api/v1/auth/customers/otp/request", json={"mobile": "+14155552671"})
    assert r1.status_code == 200
    r2 = await client.post("/api/v1/auth/customers/otp/request", json={"mobile": "+14155552671"})
    assert r2.status_code == 429
    assert int(r2.headers["retry-after"]) >= 1

    # 2) Wrong OTP attempts: after 5 failures, challenge is invalidated
    _, valid_code = spy_sms.sent[-1]
    wrong_code = "000000" if valid_code != "000000" else "999999"
    for _ in range(settings.OTP_MAX_ATTEMPTS):
        bad = await client.post(
            "/api/v1/auth/customers/otp/verify",
            json={"mobile": "+14155552671", "otp": wrong_code},
        )
        assert bad.status_code == 401
        assert bad.json()["detail"] == "Invalid or expired OTP"

    # Even the valid code fails after max attempts
    exhausted = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+14155552671", "otp": valid_code},
    )
    assert exhausted.status_code == 401

    # 3) Backdate prior challenge past cooldown -> issuing new OTP invalidates older unconsumed one
    old_ch = list(fake_db._store[OTPChallenge].values())[-1]
    old_ch.created_at = datetime.now(UTC) - timedelta(seconds=120)
    old_ch.consumed_at = None

    r3 = await client.post("/api/v1/auth/customers/otp/request", json={"mobile": "+14155552671"})
    assert r3.status_code == 200
    assert old_ch.consumed_at is not None

    # Verify with new OTP logs in migrated user and flips mobile_verified_status=True
    _, new_code = spy_sms.sent[-1]
    v_migrated = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+14155552671", "otp": new_code},
    )
    assert v_migrated.status_code == 200
    assert v_migrated.json()["is_new_user"] is False
    assert migrated.mobile_verified_status is True

    # 4) Expired challenge rejected
    await customer_user_service.create(
        db,
        CustomerUserCreate(mobile="+447911123456"),
    )
    await client.post("/api/v1/auth/customers/otp/request", json={"mobile": "+447911123456"})
    _, exp_code = spy_sms.sent[-1]
    exp_ch = list(fake_db._store[OTPChallenge].values())[-1]
    exp_ch.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert (
        await client.post(
            "/api/v1/auth/customers/otp/verify",
            json={"mobile": "+447911123456", "otp": exp_code},
        )
    ).status_code == 401

    # 5) Inactive customer: generic 200 on request, no SMS sent
    await customer_user_service.create(
        db,
        CustomerUserCreate(mobile="+14155550102", active=False),
    )
    sent_before = len(spy_sms.sent)
    inactive_req = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": "+14155550102"},
    )
    assert inactive_req.status_code == 200
    assert len(spy_sms.sent) == sent_before

    # 6) Hourly per-mobile limit (5/hr) enforced with 429 + Retry-After
    now = datetime.now(UTC)
    for i in range(settings.OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR):
        fake_db.add(
            OTPChallenge(
                mobile="+14155550155",
                code_hash="a" * 64,
                purpose="customer_login",
                expires_at=now + timedelta(minutes=5),
                attempts=0,
                consumed_at=now,
                ip_address="10.0.0.2",
                created_at=now - timedelta(minutes=10 + i),
            )
        )
    await fake_db.commit()
    hourly_mobile_resp = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": "+14155550155"},
    )
    assert hourly_mobile_resp.status_code == 429
    assert int(hourly_mobile_resp.headers["retry-after"]) >= 1

    # 7) Hourly per-IP limit (20/hr) enforced with 429 + Retry-After
    for i in range(settings.OTP_MAX_REQUESTS_PER_IP_PER_HOUR):
        fake_db.add(
            OTPChallenge(
                mobile=f"+141555502{i:02d}",
                code_hash="b" * 64,
                purpose="customer_login",
                expires_at=now + timedelta(minutes=5),
                attempts=0,
                consumed_at=now,
                ip_address="127.0.0.1",
                created_at=now - timedelta(minutes=5),
            )
        )
    await fake_db.commit()
    hourly_ip_resp = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": "+14155550199"},
    )
    assert hourly_ip_resp.status_code == 429
    assert int(hourly_ip_resp.headers["retry-after"]) >= 1


async def test_otp_verify_race_condition_and_cleanup(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    spy_sms: SpySMSProvider,
) -> None:
    db = cast(AsyncSession, fake_db)
    await client.post("/api/v1/auth/customers/otp/request", json={"mobile": "+14155550188"})
    _, code = spy_sms.sent[-1]

    # Simulate concurrent request winning the insert before our verify commit
    await customer_user_service.create(
        db,
        CustomerUserCreate(mobile="+14155550188", mobile_verified_status=True),
    )
    # Force unique violation on next commit if insert were attempted; also verify re-fetch works
    raced_resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+14155550188", "otp": code},
    )
    assert raced_resp.status_code == 200
    assert raced_resp.json()["is_new_user"] is False

    # Test direct unique violation recovery inside get_or_create_verified_by_mobile
    # (simulate concurrent insert winning right before our commit)
    await customer_user_service.create(
        db,
        CustomerUserCreate(mobile="+14155550166", mobile_verified_status=False),
    )
    original_get_by_mobile = BaseUserCRUD.get_by_mobile
    calls = 0

    async def fake_first_miss(
        self_crud: BaseUserCRUD[CustomerUser, CustomerUserCreate, CustomerUserUpdate],
        session: AsyncSession,
        mob: str,
    ) -> CustomerUser | None:
        nonlocal calls
        calls += 1
        if calls == 1:
            return None
        return await original_get_by_mobile(self_crud, session, mob)

    fake_db.raise_unique_on_next_commit = True
    with patch.object(
        BaseUserCRUD,
        "get_by_mobile",
        fake_first_miss,
    ):
        recovered, is_new = await customer_user_service.get_or_create_verified_by_mobile(
            db,
            "+14155550166",
        )
    assert is_new is False
    assert recovered.mobile_verified_status is True
    assert fake_db.rolled_back is True

    # Test cleanup_expired_otp_challenges preserves recent challenges and deletes old ones
    now = datetime.now(UTC)
    old_expired = OTPChallenge(
        mobile="+14155550177",
        code_hash="c" * 64,
        purpose="customer_login",
        expires_at=now - timedelta(hours=30),
        attempts=0,
        consumed_at=None,
        created_at=now - timedelta(hours=31),
    )
    recent_consumed = OTPChallenge(
        mobile="+14155550177",
        code_hash="d" * 64,
        purpose="customer_login",
        expires_at=now + timedelta(minutes=4),
        attempts=0,
        consumed_at=now,
        created_at=now - timedelta(minutes=1),
    )
    fake_db.add(old_expired)
    fake_db.add(recent_consumed)
    await fake_db.commit()

    deleted_count = await cleanup_expired_otp_challenges(db, retention_hours=24)
    assert deleted_count >= 1
    assert old_expired.id not in fake_db._store[OTPChallenge]
    assert recent_consumed.id in fake_db._store[OTPChallenge]


async def test_profile_validation_and_customer_access_matrix(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    db = cast(AsyncSession, fake_db)
    c1 = await customer_user_service.create(
        db,
        CustomerUserCreate(mobile="+14155550111"),
    )
    await customer_user_service.create(
        db,
        CustomerUserCreate(mobile="+14155550112", email="taken@example.com"),
    )
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant A",
            email="ma@example.com",
            mobile="+14155550113",
            password="Password1",
        ),
    )
    admin = await zone_admin_service.create(
        db,
        ZoneAdminCreate(
            fullname="Admin A",
            email="aa@example.com",
            mobile="+14155550114",
            password="Password1",
        ),
    )

    c1_headers = {"Authorization": f"Bearer {create_access_token(c1.id, 'customer')}"}
    m_headers = {"Authorization": f"Bearer {create_access_token(merchant.id, 'merchant')}"}
    admin_headers = {"Authorization": f"Bearer {create_access_token(admin.id, 'zone_admin')}"}

    # Only customer role can access /customers/me and /customers/me/profile
    assert (await client.get("/api/v1/customers/me", headers=m_headers)).status_code == 403
    assert (await client.get("/api/v1/customers/me", headers=admin_headers)).status_code == 403
    assert (
        await client.patch(
            "/api/v1/customers/me/profile",
            json={"fullname": "Admin"},
            headers=admin_headers,
        )
    ).status_code == 403

    # Validation checks on PATCH /customers/me/profile
    today = datetime.now(UTC).date()
    too_young_dob = date(today.year - 10, 1, 1).isoformat()
    future_dob = (today + timedelta(days=5)).isoformat()

    for invalid_payload in (
        {"fullname": "A"},
        {"fullname": "A" * 101},
        {"date_of_birth": future_dob},
        {"date_of_birth": too_young_dob},
        {"gender": "invalid_gender"},
        {"email": "not-an-email"},
        {"mobile": "+14155559999"},
        {"active": False},
        {"profile_completed_at": datetime.now(UTC).isoformat()},
        {"mobile_verified_status": False},
        {"unknown_field": "abc"},
    ):
        res = await client.patch(
            "/api/v1/customers/me/profile",
            json=invalid_payload,
            headers=c1_headers,
        )
        assert res.status_code == 422, f"Expected 422 for {invalid_payload}"

    # Duplicate email returns 409
    dup_email = await client.patch(
        "/api/v1/customers/me/profile",
        json={"email": "TAKEN@example.com"},
        headers=c1_headers,
    )
    assert dup_email.status_code == 409

    # Customer cannot access zone_admin customer CRUD endpoints
    assert (await client.get("/api/v1/customers", headers=c1_headers)).status_code == 403
    assert (await client.get(f"/api/v1/customers/{c1.id}", headers=c1_headers)).status_code == 403
    assert (
        await client.patch(
            f"/api/v1/customers/{c1.id}",
            json={"fullname": "Hack"},
            headers=c1_headers,
        )
    ).status_code == 403
    assert (
        await client.delete(f"/api/v1/customers/{c1.id}", headers=c1_headers)
    ).status_code == 403
    assert (
        await client.post(
            "/api/v1/customers",
            json={"mobile": "+14155550119"},
            headers=c1_headers,
        )
    ).status_code == 403

    # zone_admin can manage customers via CRUD endpoints
    assert (
        await client.get(f"/api/v1/customers/{c1.id}", headers=admin_headers)
    ).status_code == 200
    assert (
        await client.patch(
            f"/api/v1/customers/{c1.id}",
            json={"fullname": "Admin Updated"},
            headers=admin_headers,
        )
    ).status_code == 200
    assert (
        await client.delete(f"/api/v1/customers/{c1.id}", headers=admin_headers)
    ).status_code == 204


async def test_customer_self_delete_with_otp_flow(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    spy_sms: SpySMSProvider,
) -> None:
    db = cast(AsyncSession, fake_db)

    # 1. Log in / register a customer via login OTP
    await client.post("/api/v1/auth/customers/otp/request", json={"mobile": "+919876500001"})
    _, login_code = spy_sms.sent[-1]
    verify_resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+919876500001", "otp": login_code},
    )
    assert verify_resp.status_code == 200
    tokens = verify_resp.json()
    cust_headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    # 2. Non-customer roles cannot call /customers/me/delete/otp or DELETE /customers/me
    admin = await zone_admin_service.create(
        db,
        ZoneAdminCreate(
            fullname="Admin DelCheck",
            email="admin-delcheck@example.com",
            mobile="+14155550911",
            password="Password1",
        ),
    )
    admin_headers = {"Authorization": f"Bearer {create_access_token(admin.id, 'zone_admin')}"}
    assert (
        await client.post("/api/v1/customers/me/delete/otp", headers=admin_headers)
    ).status_code == 403
    assert (
        await client.request(
            "DELETE",
            "/api/v1/customers/me",
            json={"otp": "123456"},
            headers=admin_headers,
        )
    ).status_code == 403

    # 3. Customer without mobile gets 400
    no_mobile_cust = await customer_user_service.create(
        db,
        CustomerUserCreate(fullname="No Mobile"),
    )
    no_mobile_headers = {
        "Authorization": f"Bearer {create_access_token(no_mobile_cust.id, 'customer')}"
    }
    assert (
        await client.post("/api/v1/customers/me/delete/otp", headers=no_mobile_headers)
    ).status_code == 400
    assert (
        await client.request(
            "DELETE",
            "/api/v1/customers/me",
            json={"otp": "123456"},
            headers=no_mobile_headers,
        )
    ).status_code == 400

    # 4. Customer can immediately request a delete OTP (isolated from login cooldown)
    del_otp_resp = await client.post("/api/v1/customers/me/delete/otp", headers=cust_headers)
    assert del_otp_resp.status_code == 200
    assert del_otp_resp.json()["expires_in"] == settings.OTP_EXPIRE_MINUTES * 60
    assert del_otp_resp.json()["resend_after"] == settings.OTP_RESEND_COOLDOWN_SECONDS
    sent_mobile, delete_code = spy_sms.sent[-1]
    assert sent_mobile == "+919876500001"

    # Cooldown applies to repeated delete OTP requests
    del_cooldown = await client.post("/api/v1/customers/me/delete/otp", headers=cust_headers)
    assert del_cooldown.status_code == 429
    assert int(del_cooldown.headers["retry-after"]) >= 1

    # 5. Purpose isolation: delete OTP cannot be used for login; login OTP cannot delete account
    cross_login = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": "+919876500001", "otp": delete_code},
    )
    assert cross_login.status_code == 401

    # 6. Wrong OTP format -> 422; wrong 6-digit OTP -> 401 (account still intact)
    assert (
        await client.request(
            "DELETE",
            "/api/v1/customers/me",
            json={"otp": "abc"},
            headers=cust_headers,
        )
    ).status_code == 422

    wrong_code = "000000" if delete_code != "000000" else "999999"
    assert (
        await client.request(
            "DELETE",
            "/api/v1/customers/me",
            json={"otp": wrong_code},
            headers=cust_headers,
        )
    ).status_code == 401
    assert (await client.get("/api/v1/customers/me", headers=cust_headers)).status_code == 200

    # 7. Valid delete OTP permanently deletes the customer row
    del_resp = await client.request(
        "DELETE",
        "/api/v1/customers/me",
        json={"otp": delete_code},
        headers=cust_headers,
    )
    assert del_resp.status_code == 204
    assert del_resp.content == b""

    # Verify customer row is completely gone and existing tokens are rejected
    assert await customer_user_service.get_by_mobile(db, "+919876500001") is None
    assert (await client.get("/api/v1/customers/me", headers=cust_headers)).status_code == 401
    assert (
        await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
        )
    ).status_code == 401

