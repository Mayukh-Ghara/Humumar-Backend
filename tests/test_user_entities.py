import uuid
from typing import Any, cast

import pytest
from httpx import AsyncClient
from pydantic import ValidationError
from sqlalchemy import CheckConstraint, Date, DateTime
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

import app.models  # noqa: F401
from app.core.security import create_access_token
from app.db.base import Base
from app.schemas.delivery_user import DeliveryUserUpdate
from app.schemas.merchant_user import MerchantUserCreate, MerchantUserUpdate
from app.schemas.zone_admin import ZoneAdminCreate
from app.services.base_user_service import BaseUserCRUD, ConflictError
from app.services.customer_user_service import customer_user_service
from app.services.delivery_user_service import delivery_user_service
from app.services.merchant_user_service import merchant_user_service
from app.services.zone_admin_service import zone_admin_service
from tests.conftest import InMemoryAsyncSession


def test_models_registered_and_schema_columns() -> None:
    expected_tables = {
        "merchant_user",
        "customer_user",
        "delivery_user",
        "zone_admin",
        "otp_challenge",
    }
    assert expected_tables.issubset(Base.metadata.tables.keys())

    for table_name in ("merchant_user", "delivery_user", "zone_admin"):
        table = Base.metadata.tables[table_name]
        expected_cols = {
            "id",
            "fullname",
            "email",
            "mobile",
            "password_hash",
            "properties",
            "active",
            "email_verified_status",
            "created_at",
            "updated_at",
        }
        if table_name == "merchant_user":
            expected_cols.add("mobile_verified_status")
            assert table.columns["email"].nullable is True
            assert table.columns["mobile_verified_status"].nullable is False
        else:
            assert table.columns["email"].nullable is False
        assert set(table.columns.keys()) == expected_cols
        assert table.columns["password_hash"].nullable is True
        assert isinstance(table.columns["properties"].type, JSONB)
        assert table.columns["properties"].nullable is False
        assert table.columns["mobile"].nullable is False

        created_at_type = table.columns["created_at"].type
        updated_at_type = table.columns["updated_at"].type
        assert isinstance(created_at_type, DateTime)
        assert isinstance(updated_at_type, DateTime)
        assert created_at_type.timezone is True
        assert updated_at_type.timezone is True
        assert table.columns["updated_at"].onupdate is not None

        unique_indexed_cols = {
            tuple(idx.columns.keys()): idx.unique for idx in table.indexes
        }
        assert unique_indexed_cols[("email",)] is True
        assert unique_indexed_cols[("mobile",)] is True

    cust_table = Base.metadata.tables["customer_user"]
    assert set(cust_table.columns.keys()) == {
        "id",
        "fullname",
        "email",
        "mobile",
        "password_hash",
        "auth_provider",
        "gender",
        "date_of_birth",
        "properties",
        "active",
        "email_verified_status",
        "mobile_verified_status",
        "profile_completed_at",
        "created_at",
        "updated_at",
    }
    assert cust_table.columns["fullname"].nullable is True
    assert cust_table.columns["email"].nullable is True
    assert cust_table.columns["mobile"].nullable is False
    assert cust_table.columns["password_hash"].nullable is True
    assert cust_table.columns["auth_provider"].nullable is False
    assert cust_table.columns["gender"].nullable is True
    assert isinstance(cust_table.columns["date_of_birth"].type, Date)
    assert cust_table.columns["mobile_verified_status"].nullable is False
    assert isinstance(cust_table.columns["profile_completed_at"].type, DateTime)
    assert cust_table.columns["profile_completed_at"].type.timezone is True
    assert any(
        isinstance(c, CheckConstraint) and "prefer_not_to_say" in str(c.sqltext)
        for c in cust_table.constraints
    )

    otp_table = Base.metadata.tables["otp_challenge"]
    assert set(otp_table.columns.keys()) == {
        "id",
        "mobile",
        "code_hash",
        "purpose",
        "expires_at",
        "attempts",
        "consumed_at",
        "ip_address",
        "created_at",
    }
    assert any(
        tuple(idx.columns.keys()) == ("mobile", "created_at") for idx in otp_table.indexes
    )


def test_schema_validation_rules() -> None:
    valid = MerchantUserCreate(
        fullname="  Alice Merchant  ",
        email="Alice@Example.com",
        mobile=" +1 (415) 555-2671 ",
        password="Password123",
    )
    assert valid.fullname == "Alice Merchant"
    assert valid.email == "alice@example.com"
    assert valid.mobile == "+14155552671"
    assert valid.properties == {}
    assert valid.active is True
    assert valid.email_verified_status is False

    with pytest.raises(ValidationError):
        MerchantUserCreate(
            fullname="Alice",
            email="not-an-email",
            mobile="+14155552671",
            password="Password123",
        )

    for bad_mobile in ("", "123", "abc1234567", "+123456789012345678"):
        with pytest.raises(ValidationError):
            MerchantUserCreate(
                fullname="Alice",
                email="a@example.com",
                mobile=bad_mobile,
                password="Password123",
            )

    for bad_password in ("short1", "onlyletters", "12345678", "a" * 129 + "1"):
        with pytest.raises(ValidationError):
            MerchantUserCreate(
                fullname="Alice",
                email="a@example.com",
                mobile="+14155552671",
                password=bad_password,
            )

    # Merchant email is nullable, while mobile remains non-nullable; other roles reject null email
    assert MerchantUserUpdate.model_validate({"email": None}).email is None
    with pytest.raises(ValidationError):
        MerchantUserUpdate.model_validate({"mobile": None})
    with pytest.raises(ValidationError):
        DeliveryUserUpdate.model_validate({"email": None})

    with pytest.raises(ValidationError):
        MerchantUserUpdate.model_validate({"fullname": "   "})


@pytest.mark.parametrize(
    ("prefix", "service", "requires_password"),
    [
        ("/api/v1/customers", customer_user_service, False),
        ("/api/v1/delivery-users", delivery_user_service, True),
        ("/api/v1/zone-admins", zone_admin_service, True),
    ],
)
async def test_user_entity_crud_endpoints(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    prefix: str,
    service: BaseUserCRUD[Any, Any, Any],
    requires_password: bool,
) -> None:
    db_session = cast(AsyncSession, fake_db)
    admin = await zone_admin_service.create(
        db_session,
        ZoneAdminCreate(
            fullname="Seed Zone Admin",
            email="seed-admin@example.com",
            mobile="+14155550000",
            password="AdminPassword1",
        ),
    )
    admin_headers = {
        "Authorization": f"Bearer {create_access_token(admin.id, 'zone_admin')}"
    }

    payload1: dict[str, Any] = {
        "fullname": "User One",
        "email": "one@example.com",
        "mobile": "+14155550101",
        "properties": {"tier": "gold"},
    }
    payload2: dict[str, Any] = {
        "fullname": "User Two",
        "email": "two@example.com",
        "mobile": "+14155550102",
        "active": False,
        "email_verified_status": True,
    }
    if requires_password:
        payload1["password"] = "Password123"
        payload2["password"] = "Password123"

    # Create two records
    r1 = await client.post(prefix, json=payload1, headers=admin_headers)
    assert r1.status_code == 201
    user1 = r1.json()
    assert uuid.UUID(user1["id"])
    assert "password" not in user1
    assert "password_hash" not in user1
    assert user1["properties"] == {"tier": "gold"}
    assert user1["active"] is True
    assert user1["email_verified_status"] is False
    assert user1["created_at"]
    assert user1["updated_at"]

    r2 = await client.post(prefix, json=payload2, headers=admin_headers)
    assert r2.status_code == 201
    user2 = r2.json()
    assert user2["active"] is False
    assert user2["email_verified_status"] is True

    # Duplicate email and mobile return 409
    dup_email_payload: dict[str, Any] = {
        "fullname": "Dup Email",
        "email": "one@example.com",
        "mobile": "+14155550199",
    }
    dup_mobile_payload: dict[str, Any] = {
        "fullname": "Dup Mobile",
        "email": "unique@example.com",
        "mobile": "+14155550102",
    }
    if requires_password:
        dup_email_payload["password"] = "Password123"
        dup_mobile_payload["password"] = "Password123"

    dup_email = await client.post(prefix, json=dup_email_payload, headers=admin_headers)
    assert dup_email.status_code == 409

    dup_mobile = await client.post(prefix, json=dup_mobile_payload, headers=admin_headers)
    assert dup_mobile.status_code == 409

    # List with skip & limit pagination
    listed = await client.get(f"{prefix}?skip=0&limit=10", headers=admin_headers)
    assert listed.status_code == 200
    assert any(item["id"] == user1["id"] for item in listed.json())
    assert any(item["id"] == user2["id"] for item in listed.json())

    # Read one & 404
    fetched = await client.get(f"{prefix}/{user1['id']}", headers=admin_headers)
    assert fetched.status_code == 200
    assert fetched.json()["email"] == "one@example.com"

    missing_id = uuid.uuid4()
    assert (await client.get(f"{prefix}/{missing_id}", headers=admin_headers)).status_code == 404

    # Direct CRUD lookup methods
    by_email = await service.get_by_email(db_session, "one@example.com")
    assert by_email is not None and str(by_email.id) == user1["id"]
    by_mobile = await service.get_by_mobile(db_session, "+14155550102")
    assert by_mobile is not None and str(by_mobile.id) == user2["id"]

    # Partial update (PATCH) and empty PATCH
    empty_patch = await client.patch(f"{prefix}/{user1['id']}", json={}, headers=admin_headers)
    assert empty_patch.status_code == 200

    patched = await client.patch(
        f"{prefix}/{user1['id']}",
        json={"fullname": "User One Updated", "email": "one@example.com", "active": False},
        headers=admin_headers,
    )
    assert patched.status_code == 200
    assert patched.json()["fullname"] == "User One Updated"
    assert patched.json()["active"] is False

    # PATCH conflict on another user's email/mobile
    patch_email_conflict = await client.patch(
        f"{prefix}/{user1['id']}",
        json={"email": "two@example.com"},
        headers=admin_headers,
    )
    assert patch_email_conflict.status_code == 409

    patch_mobile_conflict = await client.patch(
        f"{prefix}/{user1['id']}",
        json={"mobile": "+14155550102"},
        headers=admin_headers,
    )
    assert patch_mobile_conflict.status_code == 409
    assert (
        await client.patch(
            f"{prefix}/{missing_id}",
            json={"active": False},
            headers=admin_headers,
        )
    ).status_code == 404

    # Delete & 404
    deleted = await client.delete(f"{prefix}/{user1['id']}", headers=admin_headers)
    assert deleted.status_code == 204
    assert deleted.content == b""
    assert (
        await client.get(f"{prefix}/{user1['id']}", headers=admin_headers)
    ).status_code == 404
    assert (
        await client.delete(f"{prefix}/{missing_id}", headers=admin_headers)
    ).status_code == 404


async def test_integrity_error_maps_to_conflict_error(fake_db: InMemoryAsyncSession) -> None:
    fake_db.raise_unique_on_commit = True
    payload = MerchantUserCreate(
        fullname="Race Condition User",
        email="race@example.com",
        mobile="+14155550999",
        password="Password123",
    )
    with pytest.raises(ConflictError):
        await merchant_user_service.create(cast(AsyncSession, fake_db), payload)
    assert fake_db.rolled_back is True
