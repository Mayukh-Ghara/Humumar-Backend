from app.models.base_user import BaseUser


class DeliveryUser(BaseUser):
    """SQLAlchemy model for the delivery_user table."""

    __tablename__ = "delivery_user"
