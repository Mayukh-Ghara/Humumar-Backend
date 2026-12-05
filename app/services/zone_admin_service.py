from app.models.zone_admin import ZoneAdmin
from app.schemas.zone_admin import ZoneAdminCreate, ZoneAdminUpdate
from app.services.base_user_service import PasswordAuthUserCRUD


class ZoneAdminCRUD(PasswordAuthUserCRUD[ZoneAdmin, ZoneAdminCreate, ZoneAdminUpdate]):
    """CRUD service for zone admins."""


zone_admin_service = ZoneAdminCRUD(ZoneAdmin)
