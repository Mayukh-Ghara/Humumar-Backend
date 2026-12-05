from app.models.base_user import BaseUser


class ZoneAdmin(BaseUser):
    """SQLAlchemy model for the zone_admin table."""

    __tablename__ = "zone_admin"
