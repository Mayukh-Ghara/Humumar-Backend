from geoalchemy2 import WKTElement
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import BusinessError
from app.core.security import hash_password
from app.models.address import Address
from app.models.merchant_user import MerchantUser
from app.models.shop import Shop
from app.schemas.merchant_registration import MerchantRegisterRequest
from app.schemas.merchant_user import MerchantUserCreate, MerchantUserUpdate
from app.services.base_user_service import PasswordAuthUserCRUD, _is_unique_violation


def _map_registration_conflict(exc: IntegrityError) -> BusinessError:
    """Map PostgreSQL unique-constraint violations to structured 409 error codes."""
    msg = str(exc.orig or exc).lower()
    if "email" in msg:
        return BusinessError(
            status_code=409,
            code="EMAIL_ALREADY_REGISTERED",
            detail="Email address is already registered",
        )
    return BusinessError(
        status_code=409,
        code="MOBILE_ALREADY_REGISTERED",
        detail="Mobile number is already registered",
    )


class MerchantUserCRUD(
    PasswordAuthUserCRUD[MerchantUser, MerchantUserCreate, MerchantUserUpdate]
):
    """CRUD service for merchant users."""

    async def register_with_shop(
        self,
        db: AsyncSession,
        payload: MerchantRegisterRequest,
    ) -> tuple[MerchantUser, Shop]:
        """Atomically create a verified merchant, shop address, and shop in one transaction."""
        personal = payload.personal
        shop_input = payload.shop
        addr_input = payload.address

        if await self.get_by_mobile(db, personal.mobile) is not None:
            raise BusinessError(
                status_code=409,
                code="MOBILE_ALREADY_REGISTERED",
                detail="Mobile number is already registered",
            )
        if (
            personal.email is not None
            and await self.get_by_email(db, str(personal.email)) is not None
        ):
            raise BusinessError(
                status_code=409,
                code="EMAIL_ALREADY_REGISTERED",
                detail="Email address is already registered",
            )

        point_geom = (
            WKTElement(f"POINT({addr_input.longitude} {addr_input.latitude})", srid=4326)
            if addr_input.latitude is not None and addr_input.longitude is not None
            else None
        )

        merchant = MerchantUser(
            fullname=personal.fullname,
            mobile=personal.mobile,
            email=str(personal.email) if personal.email is not None else None,
            password_hash=hash_password(personal.password),
            properties={},
            active=True,
            email_verified_status=False,
            mobile_verified_status=True,
        )
        try:
            db.add(merchant)
            await db.flush()

            address = Address(
                point_geom=point_geom,
                state=addr_input.state,
                district=addr_input.district,
                city=addr_input.city,
                locality=addr_input.locality,
                pincode=addr_input.pincode,
                digipin=addr_input.digipin,
                landmark=addr_input.landmark,
                zone_id=None,
                user_id=None,
            )
            db.add(address)
            await db.flush()

            shop = Shop(
                merchant_user_id=merchant.id,
                address_id=address.id,
                name=shop_input.name,
                shop_category=shop_input.category,
                description=shop_input.description,
                logo_url=shop_input.logo_url,
                image_url=shop_input.image_url,
                properties={},
            )
            db.add(shop)
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            if _is_unique_violation(exc):
                raise _map_registration_conflict(exc) from exc
            raise
        except Exception:
            await db.rollback()
            raise

        await db.refresh(merchant)
        await db.refresh(shop)
        return merchant, shop


merchant_user_service = MerchantUserCRUD(MerchantUser)