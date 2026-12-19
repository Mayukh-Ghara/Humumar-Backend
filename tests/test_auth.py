import uuid
from datetime import UTC, datetime, timedelta
from typing import cast

import fakeredis
import jwt
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    InvalidTokenError,
    create_access_token,
    decode_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)
from app.models.user_login_session import UserLoginSession
from app.schemas.customer_user import CustomerUserCreate
from app.schemas.delivery_user import DeliveryUserCreate
from app.schemas.merchant_user import MerchantUserCreate
from app.schemas.zone_admin import ZoneAdminCreate
from app.services.base_user_service import ConflictError
from app.services.customer_user_service import customer_user_service
from app.services.delivery_user_service import delivery_user_service
from app.services.login_session_service import login_session_service
from app.services.merchant_user_service import merchant_user_service
from app.services.zone_admin_service import zone_admin_service
from scripts.create_zone_admin import create_zone_admin_record
from tests.conftest import InMemoryAsyncSession


def test_argon2_hashing_and_jwt_claims() -> None:
    hashed = hash_password("SecretPass1")
    assert hashed.startswith("$argon2id$")
    assert verify_password("SecretPass1", hashed) is True
    assert verify_password("WrongPass1", hashed) is False
    assert verify_password("SecretPass1", "") is False

    user_id = uuid.uuid4()
    access = create_access_token(user_id, "merchant", session_id=42)

    access_payload = decode_token(access, expected_type="access")
    assert access_payload.sub == user_id
    assert access_payload.role == "merchant"
    assert access_payload.type == "access"
    assert access_payload.sid == 42
    assert isinstance(access_payload.jti, uuid.UUID)

    # Refresh tokens are opaque high-entropy strings, not JWTs
    refresh = generate_refresh_token()
    assert refresh.startswith("rt_")
    assert len(refresh) > 40
    digest = hash_refresh_token(refresh)
    assert len(digest) == 64
    assert digest == hash_refresh_token(refresh)
    assert digest != hash_refresh_token(generate_refresh_token())

    with pytest.raises(InvalidTokenError):
        decode_token(refresh, expected_type="refresh")

    # Reject expired token
    expired = create_access_token(user_id, "merchant", expires_delta=timedelta(seconds=-5))
    with pytest.raises(InvalidTokenError):
        decode_token(expired, expected_type="access")

    # Reject tampered/none-algorithm token
    none_token = jwt.encode(
        {
            "sub": str(user_id),
            "role": "zone_admin",
            "type": "access",
            "iat": 1700000000,
            "exp": 9999999999,
            "jti": str(uuid.uuid4()),
        },
        "",
        algorithm="none",
    )
    with pytest.raises(InvalidTokenError):
        decode_token(none_token, expected_type="access")


async def test_login_flows_and_failure_cases(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant One",
            email="Merchant@Example.com",
            mobile="+14155551001",
            password="Password1",
        ),
    )
    assert merchant.password_hash is not None
    assert merchant.password_hash != "Password1"

    await delivery_user_service.create(
        db,
        DeliveryUserCreate(
            fullname="Delivery One",
            email="delivery@example.com",
            mobile="+14155551002",
            password="Password1",
        ),
    )
    await zone_admin_service.create(
        db,
        ZoneAdminCreate(
            fullname="Admin One",
            email="admin@example.com",
            mobile="+14155551003",
            password="Password1",
        ),
    )
    inactive_merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Inactive Merchant",
            email="inactive@example.com",
            mobile="+14155551004",
            password="Password1",
            active=False,
        ),
    )
    # Customer has null password_hash
    customer = await customer_user_service.create(
        db,
        CustomerUserCreate(
            fullname="Customer One",
            email="customer@example.com",
            mobile="+14155551005",
        ),
    )
    assert customer.password_hash is None

    # JSON login works for merchant, delivery, zone_admin
    for endpoint, email, expected_role in (
        ("/api/v1/auth/merchants/login", "merchant@example.com", "merchant"),
        ("/api/v1/auth/delivery-users/login", "delivery@example.com", "delivery"),
        ("/api/v1/auth/zone-admins/login", "admin@example.com", "zone_admin"),
    ):
        resp = await client.post(
            endpoint,
            json={"email": email, "password": "Password1"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["token_type"] == "bearer"
        decoded = decode_token(body["access_token"], expected_type="access")
        assert decoded.role == expected_role

    # OAuth2 form login (username treated as email) works for Swagger
    form_resp = await client.post(
        "/api/v1/auth/zone-admins/login",
        data={"username": "admin@example.com", "password": "Password1"},
    )
    assert form_resp.status_code == 200
    form_claims = decode_token(form_resp.json()["access_token"], expected_type="access")
    assert form_claims.role == "zone_admin"

    assert inactive_merchant.email is not None
    # Generic 401 on wrong password, unknown email, inactive user, wrong role table
    for email, pwd in (
        ("merchant@example.com", "WrongPass1"),
        ("unknown@example.com", "Password1"),
        (inactive_merchant.email, "Password1"),
        ("admin@example.com", "Password1"),  # wrong portal for merchant login
    ):
        bad = await client.post(
            "/api/v1/auth/merchants/login",
            json={"email": email, "password": pwd},
        )
        assert bad.status_code == 401
        assert bad.json()["detail"] == "Invalid credentials"

    # Customer login endpoint must not exist
    no_cust_login = await client.post(
        "/api/v1/auth/customers/login",
        json={"email": "customer@example.com", "password": "Password1"},
    )
    assert no_cust_login.status_code == 404


async def test_refresh_me_and_change_password(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Refresh",
            email="mrefresh@example.com",
            mobile="+14155552001",
            password="OldPassword1",
        ),
    )
    customer = await customer_user_service.create(
        db,
        CustomerUserCreate(
            fullname="Customer Refresh",
            email="crefresh@example.com",
            mobile="+14155552002",
        ),
    )

    login_resp = await client.post(
        "/api/v1/auth/merchants/login",
        json={"email": "mrefresh@example.com", "password": "OldPassword1"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()

    # /auth/me returns profile and role
    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["role"] == "merchant"
    assert me_resp.json()["id"] == str(merchant.id)
    assert "password_hash" not in me_resp.json()

    # Refresh token works for merchant AND customer
    ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert ref_resp.status_code == 200
    new_tokens = ref_resp.json()
    assert new_tokens["access_token"] != tokens["access_token"]

    _, cust_refresh = await login_session_service.create_session(
        db,
        user_id=customer.id,
        role="customer",
        device_key="customer-test-device",
    )
    cust_ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": cust_refresh},
    )
    assert cust_ref_resp.status_code == 200
    assert (
        decode_token(cust_ref_resp.json()["access_token"], expected_type="access").role
        == "customer"
    )

    # Access token rejected on /refresh; refresh token rejected on /auth/me
    assert (
        await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": tokens["access_token"]},
        )
    ).status_code == 401
    bad_me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )
    assert bad_me.status_code == 401
    assert bad_me.headers["www-authenticate"] == "Bearer"

    # Change password: wrong current password fails; valid change updates login password
    bad_cp = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "WrongPassword1", "new_password": "NewPassword1"},
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert bad_cp.status_code == 401

    good_cp = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "OldPassword1", "new_password": "NewPassword1"},
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert good_cp.status_code == 200

    assert (
        await client.post(
            "/api/v1/auth/merchants/login",
            json={"email": "mrefresh@example.com", "password": "OldPassword1"},
        )
    ).status_code == 401
    assert (
        await client.post(
            "/api/v1/auth/merchants/login",
            json={"email": "mrefresh@example.com", "password": "NewPassword1"},
        )
    ).status_code == 200

    # Customer cannot call change-password
    cust_access = create_access_token(customer.id, "customer")
    cust_cp = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "OldPassword1", "new_password": "NewPassword1"},
        headers={"Authorization": f"Bearer {cust_access}"},
    )
    assert cust_cp.status_code == 403

    # Deactivated user is rejected by get_current_principal and /refresh
    merchant.active = False
    assert (
        await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
        )
    ).status_code == 401
    assert (
        await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": new_tokens["refresh_token"]},
        )
    ).status_code == 401


async def test_rbac_access_matrix_on_user_routers(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    db = cast(AsyncSession, fake_db)
    # Public signup removed for merchants (must use /api/v1/merchants/register with OTP)
    old_m_post = await client.post(
        "/api/v1/merchants",
        json={
            "fullname": "Merchant Public",
            "email": "mpub@example.com",
            "mobile": "+14155553001",
            "password": "Password1",
        },
    )
    assert old_m_post.status_code == 405

    m1 = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Public",
            email="mpub@example.com",
            mobile="+14155553001",
            password="Password1",
        ),
    )
    m1_id = str(m1.id)

    d1_resp = await client.post(
        "/api/v1/delivery-users",
        json={
            "fullname": "Delivery Public",
            "email": "dpub@example.com",
            "mobile": "+14155553002",
            "password": "Password1",
        },
    )
    assert d1_resp.status_code == 201
    d1_id = d1_resp.json()["id"]

    # Second merchant for cross-user 403 checks
    m2 = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Two",
            email="m2@example.com",
            mobile="+14155553003",
            password="Password1",
        ),
    )
    customer = await customer_user_service.create(
        db,
        CustomerUserCreate(
            fullname="Customer One",
            email="cust-rbac@example.com",
            mobile="+14155553004",
        ),
    )
    admin = await zone_admin_service.create(
        db,
        ZoneAdminCreate(
            fullname="Admin RBAC",
            email="admin-rbac@example.com",
            mobile="+14155553005",
            password="Password1",
        ),
    )

    m1_headers = {"Authorization": f"Bearer {create_access_token(m1_id, 'merchant')}"}
    m2_headers = {"Authorization": f"Bearer {create_access_token(m2.id, 'merchant')}"}
    d1_headers = {"Authorization": f"Bearer {create_access_token(d1_id, 'delivery')}"}
    c_headers = {"Authorization": f"Bearer {create_access_token(customer.id, 'customer')}"}
    admin_headers = {"Authorization": f"Bearer {create_access_token(admin.id, 'zone_admin')}"}

    # POST /zone-admins and /customers: zone_admin only
    for path, body in (
        (
            "/api/v1/zone-admins",
            {
                "fullname": "New Admin",
                "email": "newadmin@example.com",
                "mobile": "+14155553006",
                "password": "Password1",
            },
        ),
        (
            "/api/v1/customers",
            {
                "fullname": "New Cust",
                "email": "newcust@example.com",
                "mobile": "+14155553007",
            },
        ),
    ):
        assert (await client.post(path, json=body)).status_code == 401
        assert (await client.post(path, json=body, headers=m1_headers)).status_code == 403
        assert (await client.post(path, json=body, headers=admin_headers)).status_code == 201

    # GET list on all four: zone_admin only
    for path in (
        "/api/v1/merchants",
        "/api/v1/delivery-users",
        "/api/v1/zone-admins",
        "/api/v1/customers",
    ):
        assert (await client.get(path)).status_code == 401
        assert (await client.get(path, headers=m1_headers)).status_code == 403
        assert (await client.get(path, headers=c_headers)).status_code == 403
        assert (await client.get(path, headers=admin_headers)).status_code == 200

    # Self GET and PATCH allowed; other user or different role -> 403
    assert (await client.get(f"/api/v1/merchants/{m1_id}", headers=m1_headers)).status_code == 200
    assert (
        await client.patch(
            f"/api/v1/merchants/{m1_id}",
            json={"fullname": "Updated Self", "password": "HackedPassword1"},
            headers=m1_headers,
        )
    ).status_code == 200
    # Password cannot be changed via generic PATCH
    m1_obj = await merchant_user_service.get_by_id(db, uuid.UUID(m1_id))
    assert m1_obj is not None and m1_obj.password_hash is not None
    assert verify_password("Password1", m1_obj.password_hash) is True
    assert verify_password("HackedPassword1", m1_obj.password_hash) is False

    assert (await client.get(f"/api/v1/merchants/{m1_id}", headers=m2_headers)).status_code == 403
    assert (
        await client.patch(
            f"/api/v1/merchants/{m1_id}",
            json={"fullname": "Nope"},
            headers=d1_headers,
        )
    ).status_code == 403
    # Customer cannot access /customers/{id}; only zone_admin can.
    # Customer uses /customers/me instead.
    assert (
        await client.get(f"/api/v1/customers/{customer.id}", headers=c_headers)
    ).status_code == 403
    assert (
        await client.get(f"/api/v1/customers/{customer.id}", headers=admin_headers)
    ).status_code == 200
    assert (
        await client.get("/api/v1/customers/me", headers=c_headers)
    ).status_code == 200
    assert (
        await client.get(f"/api/v1/delivery-users/{d1_id}", headers=d1_headers)
    ).status_code == 200

    # DELETE: zone_admin only
    assert (
        await client.delete(f"/api/v1/merchants/{m1_id}", headers=m1_headers)
    ).status_code == 403
    assert (
        await client.delete(f"/api/v1/merchants/{m1_id}", headers=admin_headers)
    ).status_code == 204


async def test_create_zone_admin_seed_helper(fake_db: InMemoryAsyncSession) -> None:
    db = cast(AsyncSession, fake_db)
    admin = await create_zone_admin_record(
        db,
        fullname="Initial Zone Admin",
        email="First.Admin@Example.com",
        mobile="+14155559999",
        password="SeedPassword1",
    )
    assert admin.email == "first.admin@example.com"
    assert admin.password_hash is not None
    assert verify_password("SeedPassword1", admin.password_hash) is True

    with pytest.raises(ConflictError):
        await create_zone_admin_record(
            db,
            fullname="Duplicate Admin",
            email="first.admin@example.com",
            mobile="+14155558888",
            password="SeedPassword1",
        )


def test_settings_has_required_auth_config() -> None:
    assert settings.ALGORITHM == "HS256"
    assert settings.ACCESS_TOKEN_EXPIRE_MINUTES == 15
    assert settings.REFRESH_TOKEN_EXPIRE_DAYS == 7
    assert len(settings.SECRET_KEY) >= 32


async def test_refresh_token_rotation_revokes_old_token(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
) -> None:
    """After a successful /refresh, the old refresh token must be rejected (rotation)."""
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Rot",
            email="mrot@example.com",
            mobile="+14155554001",
            password="Password1",
        ),
    )

    # Login to get tokens
    login_resp = await client.post(
        "/api/v1/auth/merchants/login",
        json={"email": "mrot@example.com", "password": "Password1"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()
    old_refresh = tokens["refresh_token"]

    # First refresh succeeds and issues a new pair
    ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": old_refresh},
    )
    assert ref_resp.status_code == 200
    new_tokens = ref_resp.json()
    assert new_tokens["refresh_token"] != old_refresh
    assert new_tokens["access_token"] != tokens["access_token"]

    # Old refresh token is now revoked (rotation) -> 401
    old_ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": old_refresh},
    )
    assert old_ref_resp.status_code == 401
    assert old_ref_resp.json()["detail"] == "Invalid or expired refresh token"

    # New refresh token still works (before any reuse is detected)
    # (covered by test_refresh_token_reuse_revokes_session for reuse revocation)


async def test_revoked_login_session_refresh_token_rejected(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    """A refresh token from a revoked PostgreSQL session is rejected on /refresh."""
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Block",
            email="mblock@example.com",
            mobile="+14155554002",
            password="Password1",
        ),
    )

    session_row, refresh = await login_session_service.create_session(
        db,
        user_id=merchant.id,
        role="merchant",
        device_key="revoked-device",
    )
    assert await login_session_service.revoke_by_id(db, session_row.id, reason="logout") is True

    # /refresh with a revoked session's token -> 401
    resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired refresh token"


async def test_logout_revokes_refresh_token(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
) -> None:
    """Logout with a refresh token revokes it; subsequent /refresh is rejected."""
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Logout",
            email="mlogout@example.com",
            mobile="+14155554003",
            password="Password1",
        ),
    )

    # Login to get tokens
    login_resp = await client.post(
        "/api/v1/auth/merchants/login",
        json={"email": "mlogout@example.com", "password": "Password1"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()

    # Logout with refresh token
    logout_resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["message"] == "Logged out successfully"

    # Refresh token is now revoked -> 401
    ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert ref_resp.status_code == 401

    # Access token is also revoked -> 401 on /auth/me
    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_resp.status_code == 401


async def test_logout_without_refresh_token(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    """Logout without a refresh token revokes both the access token and its session."""
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant NoRefresh",
            email="mnorefresh@example.com",
            mobile="+14155554004",
            password="Password1",
        ),
    )

    # Login to get tokens
    login_resp = await client.post(
        "/api/v1/auth/merchants/login",
        json={"email": "mnorefresh@example.com", "password": "Password1"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()

    # Logout without refresh token (no body)
    logout_resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert logout_resp.status_code == 200

    # Access token is revoked -> 401 on /auth/me
    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_resp.status_code == 401

    # Refresh session is revoked via the access token's sid -> 401
    ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert ref_resp.status_code == 401


async def test_customer_refresh_token_rotation(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Customer refresh token rotation works after OTP login."""
    import app.services.otp as otp_module

    monkeypatch.setattr(otp_module, "generate_otp_code", lambda: "123456")
    mobile = "+14155554000"

    # Sign up via OTP
    await client.post(
        "/api/v1/auth/customers/otp/request",
        json={"mobile": mobile},
    )
    resp = await client.post(
        "/api/v1/auth/customers/otp/verify",
        json={"mobile": mobile, "otp": "123456"},
    )
    assert resp.status_code == 200
    tokens = resp.json()

    # Refresh succeeds and issues a new pair
    ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert ref_resp.status_code == 200
    new_tokens = ref_resp.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Old customer refresh token is revoked -> 401
    old_ref_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert old_ref_resp.status_code == 401

    # New refresh token works and new access token works on /auth/me
    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["role"] == "customer"


async def test_refresh_token_reuse_revokes_session(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    """Replaying a rotated refresh token revokes the whole session."""
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Reuse",
            email="mreuse@example.com",
            mobile="+14155554005",
            password="Password1",
        ),
    )

    login_resp = await client.post(
        "/api/v1/auth/merchants/login",
        json={"email": "mreuse@example.com", "password": "Password1"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()

    refresh_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refresh_resp.status_code == 200
    rotated = refresh_resp.json()

    # Replay the previously rotated token -> 401
    replay = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert replay.status_code == 401

    # Reuse revoked the whole session, so even the rotated token is now rejected
    after_reuse = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": rotated["refresh_token"]},
    )
    assert after_reuse.status_code == 401


async def test_login_same_device_key_reuses_session_row(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    """Re-login on the same device_key updates the existing session row."""
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Device",
            email="mdevice@example.com",
            mobile="+14155554006",
            password="Password1",
        ),
    )

    first_login = await client.post(
        "/api/v1/auth/merchants/login",
        json={
            "email": "mdevice@example.com",
            "password": "Password1",
            "device_key": "phone-1",
        },
    )
    assert first_login.status_code == 200

    second_login = await client.post(
        "/api/v1/auth/merchants/login",
        json={
            "email": "mdevice@example.com",
            "password": "Password1",
            "device_key": "phone-1",
        },
    )
    assert second_login.status_code == 200
    assert len(fake_db._store[UserLoginSession]) == 1
    second_tokens = second_login.json()

    # Second login's token works
    refresh_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": second_tokens["refresh_token"]},
    )
    assert refresh_resp.status_code == 200

    # A different device gets its own session row
    other_device = await client.post(
        "/api/v1/auth/merchants/login",
        json={
            "email": "mdevice@example.com",
            "password": "Password1",
            "device_key": "phone-2",
        },
    )
    assert other_device.status_code == 200
    assert len(fake_db._store[UserLoginSession]) == 2


async def test_login_without_device_key_creates_new_session(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
) -> None:
    """Omitting device_key falls back to a generated key, one session per login."""
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant NoDevice",
            email="mnodevice@example.com",
            mobile="+14155554007",
            password="Password1",
        ),
    )

    for _ in range(2):
        login_resp = await client.post(
            "/api/v1/auth/merchants/login",
            json={"email": "mnodevice@example.com", "password": "Password1"},
        )
        assert login_resp.status_code == 200

    assert len(fake_db._store[UserLoginSession]) == 2


async def test_cleanup_expired_login_sessions(
    fake_db: InMemoryAsyncSession,
) -> None:
    """Cleanup deletes sessions expired beyond the retention grace period."""
    db = cast(AsyncSession, fake_db)
    merchant = await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Merchant Cleanup",
            email="mcleanup@example.com",
            mobile="+14155554008",
            password="Password1",
        ),
    )

    expired_session, _ = await login_session_service.create_session(
        db,
        user_id=merchant.id,
        role="merchant",
        device_key="old-device",
    )
    active_session, _ = await login_session_service.create_session(
        db,
        user_id=merchant.id,
        role="merchant",
        device_key="active-device",
    )
    expired_session.expires_at = datetime.now(UTC) - timedelta(days=2)

    deleted = await login_session_service.cleanup_expired(db)
    assert deleted == 1
    remaining_ids = set(fake_db._store[UserLoginSession].keys())
    assert expired_session.id not in remaining_ids
    assert active_session.id in remaining_ids
