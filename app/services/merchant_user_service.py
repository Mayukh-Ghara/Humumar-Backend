from app.models.merchant_user import MerchantUser
from app.schemas.merchant_user import MerchantUserCreate, MerchantUserUpdate
from app.services.base_user_service import PasswordAuthUserCRUD


class MerchantUserCRUD(
    PasswordAuthUserCRUD[MerchantUser, MerchantUserCreate, MerchantUserUpdate]
):
    """CRUD service for merchant users."""


merchant_user_service = MerchantUserCRUD(MerchantUser)