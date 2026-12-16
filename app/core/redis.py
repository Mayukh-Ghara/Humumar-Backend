import asyncio
from collections.abc import AsyncGenerator

import redis.asyncio as redis
from redis.asyncio import Redis

from app.core.config import settings

_redis_client: Redis | None = None


def get_redis_client() -> Redis:
    """Return the singleton async Redis client.

    Raises:
        RuntimeError: If :func:`init_redis` has not been called yet.
    """
    if _redis_client is None:
        raise RuntimeError(
            "Redis client not initialized. Call init_redis() during app startup."
        )
    return _redis_client


async def init_redis() -> None:
    """Initialize the Redis connection pool and client.

    Retries with exponential backoff if Redis is not yet reachable (e.g. during
    container startup when Redis may still be coming up). Safe to call multiple
    times; subsequent calls are no-ops.

    Raises:
        RuntimeError: If Redis cannot be reached after the configured retries.
    """
    global _redis_client
    if _redis_client is not None:
        return

    last_error: Exception | None = None
    for attempt in range(1, settings.REDIS_CONNECT_MAX_RETRIES + 1):
        try:
            _redis_client = redis.from_url(
                str(settings.REDIS_URL),
                encoding="utf-8",
                decode_responses=True,
                max_connections=settings.REDIS_MAX_CONNECTIONS,
                health_check_interval=30,
            )
            await _redis_client.ping()
            return
        except Exception as exc:  # noqa: BLE001 — any connection error should trigger retry
            last_error = exc
            if _redis_client is not None:
                try:
                    await _redis_client.aclose()
                except Exception:
                    pass
                _redis_client = None
            if attempt < settings.REDIS_CONNECT_MAX_RETRIES:
                delay = min(
                    settings.REDIS_CONNECT_BASE_DELAY_SECONDS
                    * (2 ** (attempt - 1)),
                    settings.REDIS_CONNECT_MAX_DELAY_SECONDS,
                )
                await asyncio.sleep(delay)

    raise RuntimeError(
        f"Could not connect to Redis at {settings.REDIS_URL} "
        f"after {settings.REDIS_CONNECT_MAX_RETRIES} attempts"
    ) from last_error


async def close_redis() -> None:
    """Close the Redis connection pool.

    Safe to call multiple times; subsequent calls are no-ops.
    """
    global _redis_client
    if _redis_client is not None:
        await _redis_client.aclose()
        _redis_client = None


async def get_redis() -> AsyncGenerator[Redis, None]:
    """FastAPI dependency providing the shared async Redis client.

    The client is a process-wide singleton and is not closed per request.
    """
    client = get_redis_client()
    try:
        yield client
    finally:
        pass
