from app.models.delivery_user import DeliveryUser
from app.schemas.delivery_user import DeliveryUserCreate, DeliveryUserUpdate
from app.services.base_user_service import PasswordAuthUserCRUD


class DeliveryUserCRUD(
    PasswordAuthUserCRUD[DeliveryUser, DeliveryUserCreate, DeliveryUserUpdate]
):
    """CRUD service for delivery users."""


delivery_user_service = DeliveryUserCRUD(DeliveryUser)