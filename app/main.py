from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import RedisSession
from app.api.v1.endpoints import (
    auth,
    customers,
    delivery_users,
    items,
    merchants,
    zone_admins,
)
from app.core.config import settings
from app.core.redis import close_redis, init_redis
from app.db.session import engine, get_db
from app.services.otp import get_sms_provider

DBSession = Annotated[AsyncSession, Depends(get_db)]


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await init_redis()
    get_sms_provider()
    yield
    await close_redis()
    await engine.dispose()


app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Merchants, delivery users, and zone admins authenticate via email/password "
        "(`OAuth2PasswordBearer`). Customers authenticate passwordlessly via "
        "`/api/v1/auth/customers/otp/request` and `/api/v1/auth/customers/otp/verify`."
    ),
    lifespan=lifespan,
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
)

app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.ALLOWED_HOSTS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router, prefix="/api/v1")
app.include_router(items.router, prefix="/api/v1")
app.include_router(merchants.router, prefix="/api/v1")
app.include_router(customers.router, prefix="/api/v1")
app.include_router(delivery_users.router, prefix="/api/v1")
app.include_router(zone_admins.router, prefix="/api/v1")


@app.get("/healthz", tags=["health"])
async def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz", tags=["health"])
async def readiness(db: DBSession, redis: RedisSession) -> dict[str, str]:
    try:
        await db.execute(text("SELECT 1"))
        await redis.ping()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency unavailable",
        ) from exc
    return {"status": "ready"}
