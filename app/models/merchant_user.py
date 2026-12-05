from app.models.base_user import BaseUser


class MerchantUser(BaseUser):
    """SQLAlchemy model for the merchant_user table."""

    __tablename__ = "merchant_user"
