import uuid

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.phone import normalize_e164_mobile
from app.core.security import hash_password, verify_dummy_password, verify_password
from app.models.base_user import BaseUser


class ConflictError(Exception):
    """Raised when a unique field such as email or mobile already exists."""


def _is_unique_violation(exc: IntegrityError) -> bool:
    """Return True if an IntegrityError was caused by a unique constraint violation."""
    orig = exc.orig
    if orig is None:
        return False
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate == "23505":
        return True
    return "unique constraint" in str(orig).lower()


class BaseUserCRUD[
    ModelT: BaseUser,
    CreateSchemaT: BaseModel,
    UpdateSchemaT: BaseModel,
]:
    """Generic async CRUD base class for user-like models."""

    def __init__(self, model: type[ModelT]) -> None:
        self.model = model

    async def get_by_id(self, db: AsyncSession, id: uuid.UUID) -> ModelT | None:
        """Fetch a single record by its UUID primary key."""
        return await db.get(self.model, id)

    async def get_by_email(self, db: AsyncSession, email: str) -> ModelT | None:
        """Fetch a single record by email address."""
        stmt = select(self.model).where(self.model.email == email)
        return await db.scalar(stmt)

    async def get_by_mobile(self, db: AsyncSession, mobile: str) -> ModelT | None:
        """Normalize mobile to E.164 and fetch the matching record."""
        normalized_mobile = normalize_e164_mobile(mobile)
        stmt = select(self.model).where(self.model.mobile == normalized_mobile)
        return await db.scalar(stmt)

    async def get_multi(
        self,
        db: AsyncSession,
        skip: int = 0,
        limit: int = 100,
    ) -> list[ModelT]:
        """Return a paginated list of records."""
        stmt = (
            select(self.model)
            .order_by(self.model.created_at.asc(), self.model.id.asc())
            .offset(skip)
            .limit(limit)
        )
        result = await db.scalars(stmt)
        return list(result.all())

    async def create(self, db: AsyncSession, payload: CreateSchemaT) -> ModelT:
        """Create a new record after validating unique email and mobile."""
        data = payload.model_dump()
        email_value = data.get("email")
        mobile_value = data.get("mobile")
        if mobile_value is not None:
            mobile_value = normalize_e164_mobile(str(mobile_value))
            data["mobile"] = mobile_value
        await self._ensure_unique_fields(
            db,
            email=str(email_value) if email_value is not None else None,
            mobile=mobile_value,
        )
        raw_password = data.pop("password", None)
        if raw_password is not None:
            data["password_hash"] = hash_password(raw_password)
        db_obj = self.model(**data)
        db.add(db_obj)
        return await self._commit_and_refresh(db, db_obj)

    async def update(
        self,
        db: AsyncSession,
        db_obj: ModelT,
        payload: UpdateSchemaT,
    ) -> ModelT:
        """Partially update an existing record."""
        update_data = payload.model_dump(exclude_unset=True)
        update_data.pop("password", None)
        update_data.pop("password_hash", None)
        if not update_data:
            return db_obj

        if update_data.get("mobile") is not None:
            update_data["mobile"] = normalize_e164_mobile(str(update_data["mobile"]))

        await self._ensure_unique_fields(
            db,
            email=update_data.get("email"),
            mobile=update_data.get("mobile"),
            exclude_id=db_obj.id,
        )

        for field, value in update_data.items():
            setattr(db_obj, field, value)

        return await self._commit_and_refresh(db, db_obj)

    async def delete(self, db: AsyncSession, id: uuid.UUID) -> ModelT | None:
        """Delete a record by ID, returning it or None if it does not exist."""
        db_obj = await self.get_by_id(db, id)
        if db_obj is None:
            return None
        await db.delete(db_obj)
        await db.commit()
        return db_obj

    async def _ensure_unique_fields(
        self,
        db: AsyncSession,
        *,
        email: str | None = None,
        mobile: str | None = None,
        exclude_id: uuid.UUID | None = None,
    ) -> None:
        if email is not None:
            existing_email = await self.get_by_email(db, email)
            if existing_email is not None and existing_email.id != exclude_id:
                raise ConflictError("Email already exists")
        if mobile is not None:
            existing_mobile = await self.get_by_mobile(db, mobile)
            if existing_mobile is not None and existing_mobile.id != exclude_id:
                raise ConflictError("Mobile number already exists")

    async def _commit_and_refresh(self, db: AsyncSession, db_obj: ModelT) -> ModelT:
        try:
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            if _is_unique_violation(exc):
                raise ConflictError("Email or mobile number already exists") from exc
            raise
        await db.refresh(db_obj)
        return db_obj


class PasswordAuthUserCRUD[
    ModelT: BaseUser,
    CreateSchemaT: BaseModel,
    UpdateSchemaT: BaseModel,
](BaseUserCRUD[ModelT, CreateSchemaT, UpdateSchemaT]):
    """CRUD service for user entities supporting email/password authentication."""

    async def authenticate(
        self,
        db: AsyncSession,
        identifier: str,
        password: str,
    ) -> ModelT | None:
        """Verify email or mobile and password, returning the user only when active."""
        cleaned = identifier.strip()
        if "@" in cleaned:
            user = await self.get_by_email(db, cleaned.lower())
        else:
            try:
                user = await self.get_by_mobile(db, cleaned)
            except ValueError:
                user = None

        if user is None or user.password_hash is None:
            verify_dummy_password(password)
            return None
        if not verify_password(password, user.password_hash):
            return None
        if not user.active:
            return None
        return user

    async def update_password(
        self,
        db: AsyncSession,
        db_obj: ModelT,
        new_password: str,
    ) -> ModelT:
        """Hash and persist a new password for the given user."""
        db_obj.password_hash = hash_password(new_password)
        return await self._commit_and_refresh(db, db_obj)