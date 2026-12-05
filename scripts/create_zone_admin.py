import argparse
import asyncio
import getpass
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

# Ensure project root is importable when invoked as `python scripts/create_zone_admin.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.db.session import AsyncSessionLocal, engine  # noqa: E402
from app.models.zone_admin import ZoneAdmin  # noqa: E402
from app.schemas.zone_admin import ZoneAdminCreate  # noqa: E402
from app.services.base_user_service import ConflictError  # noqa: E402
from app.services.zone_admin_service import zone_admin_service  # noqa: E402


async def create_zone_admin_record(
    db: AsyncSession,
    *,
    fullname: str,
    email: str,
    mobile: str,
    password: str,
) -> ZoneAdmin:
    """Validate input, refuse duplicate email/mobile, and persist a zone admin user."""
    payload = ZoneAdminCreate(
        fullname=fullname,
        email=email,
        mobile=mobile,
        password=password,
    )
    existing_email = await zone_admin_service.get_by_email(db, str(payload.email))
    if existing_email is not None:
        raise ConflictError("Email already exists")

    existing_mobile = await zone_admin_service.get_by_mobile(db, payload.mobile)
    if existing_mobile is not None:
        raise ConflictError("Mobile number already exists")

    return await zone_admin_service.create(db, payload)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create an initial Zone Admin user.")
    parser.add_argument("--fullname", required=True, help="Full name of the zone admin")
    parser.add_argument("--email", required=True, help="Email address of the zone admin")
    parser.add_argument("--mobile", required=True, help="Mobile number of the zone admin")
    return parser.parse_args(argv)


async def _run(args: argparse.Namespace) -> int:
    password = getpass.getpass("Password: ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1

    try:
        async with AsyncSessionLocal() as db:
            admin = await create_zone_admin_record(
                db,
                fullname=args.fullname,
                email=args.email,
                mobile=args.mobile,
                password=password,
            )
    except ValidationError as exc:
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"])
            print(f"Validation error ({loc}): {err['msg']}", file=sys.stderr)
        return 1
    except ConflictError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        await engine.dispose()

    print(f"Created zone_admin id={admin.id} email={admin.email}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
