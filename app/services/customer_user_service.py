from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.phone import normalize_e164_mobile
from app.models.customer_user import CustomerUser
from app.schemas.customer_user import (
    CustomerProfileUpdate,
    CustomerUserCreate,
    CustomerUserUpdate,
)
from app.services.base_user_service import BaseUserCRUD, _is_unique_violation


def _maybe_mark_profile_completed(customer: CustomerUser) -> None:
    """Set profile_completed_at once when all required profile fields become non-null."""
    if (
        customer.profile_completed_at is None
        and customer.fullname is not None
        and customer.date_of_birth is not None
        and customer.gender is not None
    ):
        customer.profile_completed_at = datetime.now(UTC)


class CustomerUserCRUD(BaseUserCRUD[CustomerUser, CustomerUserCreate, CustomerUserUpdate]):
    """CRUD service for customer users."""

    async def get_by_mobile(self, db: AsyncSession, mobile: str) -> CustomerUser | None:
        """Normalize mobile to E.164 and fetch the matching customer user."""
        normalized_mobile = normalize_e164_mobile(mobile)
        return await super().get_by_mobile(db, normalized_mobile)

    async def create(self, db: AsyncSession, payload: CustomerUserCreate) -> CustomerUser:
        """Create a customer user and mark profile completion if all profile fields are set.

        Customers authenticate passwordlessly via mobile OTP, so ``password_hash`` is
        explicitly left as ``None``.
        """
        customer = await super().create(db, payload)
        customer.password_hash = None
        if (
            customer.profile_completed_at is None
            and customer.fullname is not None
            and customer.date_of_birth is not None
            and customer.gender is not None
        ):
            _maybe_mark_profile_completed(customer)
            return await self._commit_and_refresh(db, customer)
        return customer

    async def update(
        self,
        db: AsyncSession,
        db_obj: CustomerUser,
        payload: CustomerUserUpdate,
    ) -> CustomerUser:
        """Admin partial update for a customer user."""
        update_data = payload.model_dump(exclude_unset=True)
        update_data.pop("password", None)
        update_data.pop("password_hash", None)
        update_data.pop("profile_completed_at", None)
        if not update_data:
            return db_obj

        await self._ensure_unique_fields(
            db,
            email=update_data.get("email"),
            mobile=update_data.get("mobile"),
            exclude_id=db_obj.id,
        )
        for field, value in update_data.items():
            setattr(db_obj, field, value)

        _maybe_mark_profile_completed(db_obj)
        return await self._commit_and_refresh(db, db_obj)

    async def update_profile(
        self,
        db: AsyncSession,
        customer: CustomerUser,
        payload: CustomerProfileUpdate,
    ) -> CustomerUser:
        """Apply customer self-profile updates and compute profile_completed_at server-side."""
        update_data = payload.model_dump(exclude_unset=True)
        if not update_data:
            return customer

        if "email" in update_data:
            new_email = update_data["email"]
            await self._ensure_unique_fields(
                db,
                email=new_email,
                exclude_id=customer.id,
            )
            customer.email = new_email
            customer.email_verified_status = False

        if "fullname" in update_data:
            customer.fullname = update_data["fullname"]
        if "date_of_birth" in update_data:
            customer.date_of_birth = update_data["date_of_birth"]
        if "gender" in update_data:
            customer.gender = update_data["gender"]

        _maybe_mark_profile_completed(customer)
        return await self._commit_and_refresh(db, customer)

    async def get_or_create_verified_by_mobile(
        self,
        db: AsyncSession,
        mobile: str,
    ) -> tuple[CustomerUser, bool]:
        """Fetch an existing customer or create a new OTP-verified customer safely."""
        normalized_mobile = normalize_e164_mobile(mobile)
        existing = await super().get_by_mobile(db, normalized_mobile)
        if existing is not None:
            if existing.active and not existing.mobile_verified_status:
                existing.mobile_verified_status = True
                await self._commit_and_refresh(db, existing)
            return existing, False

        customer = CustomerUser(
            mobile=normalized_mobile,
            mobile_verified_status=True,
            active=True,
            properties={},
        )
        db.add(customer)
        try:
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            if _is_unique_violation(exc):
                raced = await super().get_by_mobile(db, normalized_mobile)
                if raced is not None:
                    if raced.active and not raced.mobile_verified_status:
                        raced.mobile_verified_status = True
                        await self._commit_and_refresh(db, raced)
                    return raced, False
            raise
        await db.refresh(customer)
        return customer, True


customer_user_service = CustomerUserCRUD(CustomerUser)
