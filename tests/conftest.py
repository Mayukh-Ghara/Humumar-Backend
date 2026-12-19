import operator
import os
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+asyncpg://postgres:postgres@localhost:5432/humumar_db",
)
os.environ.setdefault("SECRET_KEY", "test-secret-key-at-least-32-characters-long")
os.environ.setdefault("OTP_HMAC_SECRET", "test-otp-hmac-secret-at-least-32-chars")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")

import fakeredis
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import operators as sa_operators
from sqlalchemy.sql.elements import BinaryExpression, BooleanClauseList, UnaryExpression

from app.db.session import get_db
from app.main import app as fastapi_app
from app.models.address import Address
from app.models.customer_user import CustomerUser
from app.models.delivery_user import DeliveryUser
from app.models.inventory import Inventory
from app.models.merchant_user import MerchantUser
from app.models.otp_challenge import OTPChallenge
from app.models.shop import Shop
from app.models.user_login_session import UserLoginSession
from app.models.zone_admin import ZoneAdmin


class FakeScalarResult:
    """Minimal scalar result wrapper mimicking SQLAlchemy ScalarResult."""

    def __init__(self, items: list[Any]) -> None:
        self._items = items

    def all(self) -> list[Any]:
        return list(self._items)


class FakeExecuteResult:
    """Minimal execute result wrapper for UPDATE/DELETE statements in tests."""

    def __init__(self, rowcount: int) -> None:
        self.rowcount = rowcount


def _eval_criterion(row: Any, criterion: Any) -> bool:
    if isinstance(criterion, BooleanClauseList):
        results = [_eval_criterion(row, child) for child in criterion.clauses]
        if criterion.operator is sa_operators.and_:
            return all(results)
        if criterion.operator is sa_operators.or_:
            return any(results)
        raise AssertionError(f"Unsupported BooleanClauseList operator: {criterion.operator}")

    if isinstance(criterion, BinaryExpression):
        col_name = criterion.left.key
        assert col_name is not None
        left_val = getattr(row, col_name)
        right_val = getattr(criterion.right, "value", None)
        op = criterion.operator

        if op is sa_operators.is_:
            return left_val is right_val
        if op is sa_operators.is_not:
            return left_val is not right_val
        if op is sa_operators.eq:
            return bool(left_val == right_val)
        if op is sa_operators.ne:
            return bool(left_val != right_val)

        if left_val is None or right_val is None:
            return False
        cmp_map = {
            sa_operators.lt: operator.lt,
            sa_operators.le: operator.le,
            sa_operators.gt: operator.gt,
            sa_operators.ge: operator.ge,
        }
        cmp_fn = cmp_map.get(op)
        if cmp_fn is not None:
            return bool(cmp_fn(left_val, right_val))

    raise AssertionError(f"Unsupported SQLAlchemy criterion in test double: {criterion!r}")


class InMemoryAsyncSession:
    """In-memory AsyncSession double supporting CRUD and OTP queries for tests."""

    def __init__(self) -> None:
        self._store: dict[type[Any], dict[Any, Any]] = {
            MerchantUser: {},
            CustomerUser: {},
            DeliveryUser: {},
            ZoneAdmin: {},
            OTPChallenge: {},
            UserLoginSession: {},
            Address: {},
            Shop: {},
            Inventory: {},
        }
        self._pending_adds: list[Any] = []
        self._pending_deletes: list[Any] = []
        self._tx_added: list[tuple[type[Any], Any]] = []
        self._tick = 0
        self._session_seq = 0
        self._int_seq: dict[type[Any], int] = {
            Address: 0,
            Shop: 0,
            Inventory: 0,
        }
        self.raise_unique_on_commit = False
        self.raise_unique_on_next_commit = False
        self.fail_on_next_shop_add = False
        self.rolled_back = False

    def _next_now(self) -> datetime:
        self._tick += 1
        return datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=self._tick)

    def add(self, instance: Any) -> None:
        self._pending_adds.append(instance)

    async def delete(self, instance: Any) -> None:
        self._pending_deletes.append(instance)

    async def get(self, model: type[Any], ident: uuid.UUID) -> Any | None:
        return self._store[model].get(ident)

    def _filter_rows(self, model: type[Any], criteria: Any) -> list[Any]:
        rows = list(self._store[model].values())
        for criterion in criteria:
            rows = [row for row in rows if _eval_criterion(row, criterion)]
        return rows

    def _sort_rows(self, rows: list[Any], order_by_clauses: Any) -> list[Any]:
        sorted_rows = list(rows)
        for clause in reversed(order_by_clauses):
            descending = False
            col_expr = clause
            if isinstance(clause, UnaryExpression):
                descending = clause.modifier is sa_operators.desc_op
                col_expr = clause.element
            col_name = col_expr.key
            assert col_name is not None
            sorted_rows.sort(key=lambda row: getattr(row, col_name), reverse=descending)
        return sorted_rows

    async def scalar(self, stmt: Any) -> Any | None:
        result = await self.scalars(stmt)
        items = result.all()
        return items[0] if items else None

    async def scalars(self, stmt: Any) -> FakeScalarResult:
        model = stmt.column_descriptions[0]["entity"]
        rows = self._filter_rows(model, stmt._where_criteria)
        if stmt._order_by_clauses:
            rows = self._sort_rows(rows, stmt._order_by_clauses)
        else:
            rows = sorted(
                rows,
                key=lambda row: (
                    getattr(row, "created_at", None) or getattr(row, "login_time", None),
                    row.id,
                ),
            )
        offset = stmt._offset or 0
        limit = stmt._limit
        sliced = rows[offset : offset + limit] if limit is not None else rows[offset:]
        return FakeScalarResult(sliced)

    async def execute(self, stmt: Any) -> FakeExecuteResult:
        model = stmt.table.entity_namespace if hasattr(stmt.table, "entity_namespace") else None
        if model is None:
            table_name = stmt.table.name
            model = next(m for m in self._store if m.__tablename__ == table_name)

        matched = self._filter_rows(model, stmt._where_criteria)
        if stmt.is_update:
            values = {k.key if hasattr(k, "key") else k: v.value for k, v in stmt._values.items()}
            for row in matched:
                for field, val in values.items():
                    setattr(row, field, val)
            return FakeExecuteResult(len(matched))

        if stmt.is_delete:
            for row in matched:
                self._store[model].pop(row.id, None)
            return FakeExecuteResult(len(matched))

        raise AssertionError(f"Unsupported statement in InMemoryAsyncSession.execute: {stmt!r}")

    async def flush(self) -> None:
        """Stage pending adds in the active transaction and populate generated IDs."""
        for obj in self._pending_adds:
            now = self._next_now()
            model = type(obj)
            if isinstance(obj, Shop) and self.fail_on_next_shop_add:
                self.fail_on_next_shop_add = False
                raise RuntimeError("Simulated shop insert failure")

            if isinstance(obj, OTPChallenge):
                if getattr(obj, "id", None) is None:
                    obj.id = uuid.uuid4()
                if getattr(obj, "purpose", None) is None:
                    obj.purpose = "customer_login"
                if getattr(obj, "attempts", None) is None:
                    obj.attempts = 0
                if getattr(obj, "created_at", None) is None:
                    obj.created_at = now
            elif isinstance(obj, UserLoginSession):
                if getattr(obj, "id", None) is None:
                    self._session_seq += 1
                    obj.id = self._session_seq
                if getattr(obj, "login_time", None) is None:
                    obj.login_time = now
                if getattr(obj, "remember_me", None) is None:
                    obj.remember_me = True
            elif isinstance(obj, (Address, Shop, Inventory)):
                if getattr(obj, "id", None) is None:
                    self._int_seq[model] += 1
                    obj.id = self._int_seq[model]
                if isinstance(obj, Shop) and getattr(obj, "properties", None) is None:
                    obj.properties = {}
                if getattr(obj, "created_at", None) is None:
                    obj.created_at = now
                obj.updated_at = now
            else:
                # User entity
                for existing in self._store[model].values():
                    if existing.id == getattr(obj, "id", None):
                        continue
                    if existing.mobile == obj.mobile:
                        orig = SimpleNamespace(
                            sqlstate="23505",
                            pgcode="23505",
                            constraint_name=f"uq_{model.__tablename__}_mobile",
                        )
                        raise IntegrityError("INSERT mobile", {}, orig)  # type: ignore[arg-type]
                    if obj.email is not None and existing.email == obj.email:
                        orig = SimpleNamespace(
                            sqlstate="23505",
                            pgcode="23505",
                            constraint_name=f"uq_{model.__tablename__}_email",
                        )
                        raise IntegrityError("INSERT email", {}, orig)  # type: ignore[arg-type]

                if getattr(obj, "id", None) is None:
                    obj.id = uuid.uuid4()
                if getattr(obj, "properties", None) is None:
                    obj.properties = {}
                if getattr(obj, "active", None) is None:
                    obj.active = True
                if getattr(obj, "email_verified_status", None) is None:
                    obj.email_verified_status = False
                if (
                    isinstance(obj, (CustomerUser, MerchantUser))
                    and getattr(obj, "mobile_verified_status", None) is None
                ):
                    obj.mobile_verified_status = False
                if getattr(obj, "created_at", None) is None:
                    obj.created_at = now
                obj.updated_at = now
            if obj.id not in self._store[model]:
                self._tx_added.append((model, obj.id))
            self._store[model][obj.id] = obj
        self._pending_adds.clear()

    async def commit(self) -> None:
        if self.raise_unique_on_commit or self.raise_unique_on_next_commit:
            self.raise_unique_on_next_commit = False
            orig = SimpleNamespace(sqlstate="23505")
            raise IntegrityError("INSERT", {}, orig)  # type: ignore[arg-type]

        await self.flush()
        self._tx_added.clear()

        for obj in self._pending_deletes:
            self._store[type(obj)].pop(obj.id, None)
        self._pending_deletes.clear()

        for model, model_rows in self._store.items():
            if model in (OTPChallenge, UserLoginSession):
                continue
            for row in model_rows.values():
                row.updated_at = self._next_now()

    async def refresh(self, instance: Any) -> None:
        return None

    async def rollback(self) -> None:
        self.rolled_back = True
        self._pending_adds.clear()
        self._pending_deletes.clear()
        for model, obj_id in self._tx_added:
            self._store[model].pop(obj_id, None)
        self._tx_added.clear()


@pytest.fixture
def fake_db() -> InMemoryAsyncSession:
    return InMemoryAsyncSession()


@pytest.fixture
async def fake_redis() -> AsyncGenerator[fakeredis.FakeAsyncRedis, None]:
    """Provide a fakeredis fake client installed as the app's Redis singleton.

    Setting ``app.core.redis._redis_client`` before the app starts makes
    ``init_redis()`` (called in lifespan) a no-op and lets ``get_redis()``
    return the fake client, so no real Redis is required in tests.
    """
    import app.core.redis as redis_module

    client = fakeredis.FakeAsyncRedis(decode_responses=True)
    previous = redis_module._redis_client
    redis_module._redis_client = client
    try:
        yield client
    finally:
        await client.aclose()
        redis_module._redis_client = previous


@pytest.fixture
async def client(
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
) -> AsyncGenerator[AsyncClient, None]:
    async def override_get_db() -> AsyncGenerator[InMemoryAsyncSession, None]:
        yield fake_db

    fastapi_app.dependency_overrides[get_db] = override_get_db
    try:
        async with AsyncClient(
            transport=ASGITransport(app=fastapi_app),
            base_url="http://localhost",
        ) as async_client:
            yield async_client
    finally:
        fastapi_app.dependency_overrides.clear()
