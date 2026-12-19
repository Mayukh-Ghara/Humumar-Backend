import argparse
import asyncio
import sys
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

# Ensure project root is importable when invoked as `python scripts/normalize_mobiles.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.core.phone import normalize_e164_mobile  # noqa: E402
from app.db.session import AsyncSessionLocal, engine  # noqa: E402
from app.models.base_user import BaseUser  # noqa: E402
from app.models.customer_user import CustomerUser  # noqa: E402
from app.models.delivery_user import DeliveryUser  # noqa: E402
from app.models.merchant_user import MerchantUser  # noqa: E402
from app.models.zone_admin import ZoneAdmin  # noqa: E402

USER_MODELS: tuple[type[BaseUser], ...] = (
    MerchantUser,
    DeliveryUser,
    ZoneAdmin,
    CustomerUser,
)


@dataclass(frozen=True, slots=True)
class NormalizationUpdate:
    """A single row requiring mobile canonicalization."""

    id: uuid.UUID
    raw_mobile: str
    normalized_mobile: str


@dataclass(frozen=True, slots=True)
class InvalidMobileRecord:
    """A row whose existing mobile cannot be parsed to E.164."""

    id: uuid.UUID
    raw_mobile: str
    error: str


@dataclass(frozen=True, slots=True)
class NormalizationPlan:
    """Dry-run plan of mobile updates, collisions, and invalid records."""

    updates: list[NormalizationUpdate]
    collisions: dict[str, list[tuple[uuid.UUID, str]]]
    invalid: list[InvalidMobileRecord]

    @property
    def has_conflicts(self) -> bool:
        return bool(self.collisions or self.invalid)


def plan_mobile_normalization(
    rows: Sequence[tuple[uuid.UUID, str]],
) -> NormalizationPlan:
    """Compute canonical E.164 updates and detect collisions/invalid numbers."""
    by_normalized: dict[str, list[tuple[uuid.UUID, str]]] = defaultdict(list)
    invalid: list[InvalidMobileRecord] = []

    for row_id, raw_mobile in rows:
        try:
            normalized = normalize_e164_mobile(raw_mobile)
        except ValueError as exc:
            invalid.append(InvalidMobileRecord(id=row_id, raw_mobile=raw_mobile, error=str(exc)))
            continue
        by_normalized[normalized].append((row_id, raw_mobile))

    collisions: dict[str, list[tuple[uuid.UUID, str]]] = {}
    updates: list[NormalizationUpdate] = []
    for normalized, entries in by_normalized.items():
        if len(entries) > 1:
            collisions[normalized] = entries
            continue
        row_id, raw_mobile = entries[0]
        if raw_mobile != normalized:
            updates.append(
                NormalizationUpdate(
                    id=row_id,
                    raw_mobile=raw_mobile,
                    normalized_mobile=normalized,
                )
            )

    return NormalizationPlan(updates=updates, collisions=collisions, invalid=invalid)


async def normalize_model_mobiles(
    db: AsyncSession,
    model: type[BaseUser],
    *,
    apply: bool = False,
) -> NormalizationPlan:
    """Inspect and optionally apply E.164 mobile normalization for a user table.

    Refuses to commit any updates if collisions or invalid numbers are present.
    """
    stmt = select(model.id, model.mobile).order_by(model.created_at.asc(), model.id.asc())
    rows = [(row_id, raw_mobile) for row_id, raw_mobile in (await db.execute(stmt)).all()]
    plan = plan_mobile_normalization(rows)

    if not apply or plan.has_conflicts or not plan.updates:
        return plan

    for item in plan.updates:
        await db.execute(
            update(model)
            .where(model.id == item.id)
            .values(mobile=item.normalized_mobile)
        )
    await db.commit()
    return plan


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Normalize existing user mobile numbers to E.164 and report collisions."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Persist normalized numbers (default is dry-run).",
    )
    return parser.parse_args(argv)


async def _run(args: argparse.Namespace) -> int:
    had_conflicts = False
    try:
        async with AsyncSessionLocal() as db:
            for model in USER_MODELS:
                table_name = model.__tablename__
                plan = await normalize_model_mobiles(db, model, apply=args.apply)
                print(
                    f"[{table_name}] updates={len(plan.updates)} "
                    f"collisions={len(plan.collisions)} invalid={len(plan.invalid)}"
                )
                for normalized, entries in plan.collisions.items():
                    had_conflicts = True
                    details = ", ".join(f"{uid}:{raw!r}" for uid, raw in entries)
                    print(
                        f"  COLLISION -> {normalized}: {details}",
                        file=sys.stderr,
                    )
                for bad in plan.invalid:
                    had_conflicts = True
                    print(
                        f"  INVALID   -> id={bad.id} mobile={bad.raw_mobile!r}: {bad.error}",
                        file=sys.stderr,
                    )
    finally:
        await engine.dispose()

    if had_conflicts:
        print(
            "Aborting: resolve collisions/invalid numbers before applying.",
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
