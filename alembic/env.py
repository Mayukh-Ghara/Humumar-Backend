import asyncio
from logging.config import fileConfig
from typing import Any

from geoalchemy2 import alembic_helpers
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

import app.models  # noqa: F401
from alembic import context
from app.core.config import settings
from app.db.base import Base

_POSTGIS_IGNORED_SCHEMAS = frozenset({"topology", "tiger", "tiger_data"})
_POSTGIS_IGNORED_TABLES = frozenset(
    {
        "spatial_ref_sys",
        "geometry_columns",
        "geography_columns",
        "raster_columns",
        "raster_overviews",
        "topology",
        "layer",
    }
)


def make_include_object(extra_ignored_tables: frozenset[str] = frozenset()) -> Any:
    """Build an Alembic ``include_object`` filter excluding PostGIS/topology tables."""

    def include_object(
        obj: Any,
        name: str | None,
        obj_type: str,
        reflected: bool,
        compare_to: Any,
    ) -> bool:
        schema = getattr(obj, "schema", None)
        if schema in _POSTGIS_IGNORED_SCHEMAS:
            return False
        if obj_type == "table" and name is not None:
            if name in _POSTGIS_IGNORED_TABLES or name in extra_ignored_tables:
                return False
        return bool(alembic_helpers.include_object(obj, name, obj_type, reflected, compare_to))

    return include_object

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Escape % characters so ConfigParser does not treat URL-encoded passwords as interpolation
db_url = str(settings.DATABASE_URL).replace("%", "%%")
config.set_main_option("sqlalchemy.url", db_url)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=str(settings.DATABASE_URL),
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        include_object=make_include_object(),
        render_item=alembic_helpers.render_item,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    ext_rows = connection.execute(
        text(
            "SELECT tablename FROM pg_tables "
            "WHERE schemaname IN ('topology', 'tiger', 'tiger_data')"
        )
    ).fetchall()
    extra_ignored = frozenset(row[0] for row in ext_rows)

    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        include_object=make_include_object(extra_ignored),
        render_item=alembic_helpers.render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.begin() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
