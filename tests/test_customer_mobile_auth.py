from typing import cast

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import create_access_token, decode_token
from app.schemas.customer_user import CustomerUserCreate
from app.services.customer_user_service import customer_user_service
from tests.conftest import InMemoryAsyncSession


@pytest.fixture
def fixed_otp_code(monkeypatch: pytest.MonkeyPatch) -> str:
    """Fix the OTP code to '123456' for predictable tests."""
    import app.services.otp as otp_module

    monkeypatch.setattr(otp_module, "generate_otp_code", lambda: "123456")
    return "123456"


async def test_customer_otp_request_and_verify_signup_new_user(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    mobile = "+14155552000"

    # No existing customer
    assert await customer_user_service.get_by_mobile(db, mobile) is None

    # Request OTP
    resp = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["expires_in"] == settings.OTP_EXPIRE_MINUTES * 60
    assert body["resend_after"] == settings.OTP_RESEND_COOLDOWN_SECONDS

    # Verify OTP -> creates new customer and issues tokens
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": fixed_otp_code},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["is_new_user"] is True
    assert body["profile_completed"] is False

    decoded = decode_token(body["access_token"], expected_type="access")
    assert decoded.role == "customer"

    # Customer now exists and is mobile-verified
    customer = await customer_user_service.get_by_mobile(db, mobile)
    assert customer is not None
    assert customer.mobile_verified_status is True
    assert customer.active is True


async def test_customer_otp_verify_login_existing_user(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    mobile = "+14155552001"

    # Pre-create an active customer
    existing = await customer_user_service.create(
        db,
        CustomerUserCreate(
            fullname="Existing Customer",
            email="existing@example.com",
            mobile=mobile,
        ),
    )
    assert existing.mobile_verified_status is False

    # Request + verify OTP -> logs in existing user, marks verified
    await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": fixed_otp_code},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_new_user"] is False

    customer = await customer_user_service.get_by_id(db, existing.id)
    assert customer is not None
    assert customer.mobile_verified_status is True


async def test_customer_otp_verify_wrong_code_401(
    client: AsyncClient,
    fixed_otp_code: str,
) -> None:
    mobile = "+14155552002"

    await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )

    # Wrong code
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": "000000"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired OTP"

    # Correct code after wrong attempts still works (attempts < max)
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": fixed_otp_code},
    )
    assert resp.status_code == 200


async def test_customer_otp_request_rate_limiting_429(
    client: AsyncClient,
    fixed_otp_code: str,
) -> None:
    mobile = "+14155552003"

    # First request succeeds
    resp = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    assert resp.status_code == 200

    # Immediate resend is blocked by cooldown (429 + Retry-After)
    resp = await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    assert resp.status_code == 429
    assert "Retry-After" in resp.headers


async def test_customer_delete_otp_flow(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fixed_otp_code: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    mobile = "+14155552004"

    customer = await customer_user_service.create(
        db,
        CustomerUserCreate(
            fullname="To Delete",
            email="todelete@example.com",
            mobile=mobile,
        ),
    )
    access_token = create_access_token(customer.id, "customer")
    headers = {"Authorization": f"Bearer {access_token}"}

    # Request delete OTP
    resp = await client.post(
        "/api/v1/customers/me/delete/otp",
        headers=headers,
    )
    assert resp.status_code == 200

    # Verify delete OTP and delete account
    resp = await client.request(
        "DELETE",
        "/api/v1/customers/me",
        json={"otp": fixed_otp_code},
        headers=headers,
    )
    assert resp.status_code == 204

    deleted = await customer_user_service.get_by_id(db, customer.id)
    assert deleted is None


async def test_logout_blocklists_token(
    client: AsyncClient,
    fixed_otp_code: str,
) -> None:
    mobile = "+14155552005"

    # Sign up via OTP
    await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": fixed_otp_code},
    )
    assert resp.status_code == 200
    access_token = resp.json()["access_token"]

    # /auth/me works
    me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me.status_code == 200

    # Logout
    resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["message"] == "Logged out successfully"

    # /auth/me now rejects the blocklisted token
    me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me.status_code == 401


async def test_jwt_blocklist_disabled_when_setting_false(
    client: AsyncClient,
    fixed_otp_code: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When JWT_BLOCKLIST_ENABLED=false, logout does not blocklist."""
    import app.core.config as config_module

    monkeypatch.setattr(config_module.settings, "JWT_BLOCKLIST_ENABLED", False)

    mobile = "+14155552006"
    await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": fixed_otp_code},
    )
    assert resp.status_code == 200
    access_token = resp.json()["access_token"]

    # Logout should not blocklist when disabled
    resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200

    # Token still works
    me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me.status_code == 200

