import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    UserRole,
    generate_refresh_token,
    hash_refresh_token,
)
from app.models.user_login_session import UserLoginSession

logger = logging.getLogger(__name__)

INVALID_REFRESH_TOKEN_ERROR_DETAIL = "Invalid or expired refresh token"


class InvalidRefreshTokenError(Exception):
    """Raised when a refresh token is unknown, revoked, expired, or reused."""


class RefreshTokenReusedError(InvalidRefreshTokenError):
    """Raised when a previously rotated refresh token is presented again."""


class LoginSessionService:
    """PostgreSQL-backed refresh-token sessions.

    One row per ``(user_id, device_key)``. Rotation overwrites the token hash
    in place and retains the previous hash so a replayed token can be detected
    and the session revoked.
    """

    # -- reads -------------------------------------------------------------

    async def _get_by_token_hash(
        self,
        db: AsyncSession,
        token_hash: str,
        *,
        for_update: bool = False,
    ) -> UserLoginSession | None:
        stmt = (
            select(UserLoginSession)
            .where(UserLoginSession.refresh_token_hash == token_hash)
            .order_by(UserLoginSession.id)
        )
        if for_update:
            stmt = stmt.with_for_update()
        return await db.scalar(stmt)

    async def _get_by_previous_token_hash(
        self,
        db: AsyncSession,
        token_hash: str,
    ) -> UserLoginSession | None:
        stmt = (
            select(UserLoginSession)
            .where(UserLoginSession.previous_refresh_token_hash == token_hash)
            .order_by(UserLoginSession.id)
        )
        return await db.scalar(stmt)

    async def _get_by_device(
        self,
        db: AsyncSession,
        *,
        user_id: uuid.UUID,
        device_key: str,
        for_update: bool = False,
    ) -> UserLoginSession | None:
        stmt = (
            select(UserLoginSession)
            .where(
                UserLoginSession.user_id == user_id,
                UserLoginSession.device_key == device_key,
            )
            .order_by(UserLoginSession.id)
        )
        if for_update:
            stmt = stmt.with_for_update()
        return await db.scalar(stmt)

    # -- writes ------------------------------------------------------------

    async def _revoke_where(
        self,
        db: AsyncSession,
        criterion: Any,
        *,
        reason: str,
        now: datetime,
    ) -> int:
        stmt = (
            update(UserLoginSession)
            .where(criterion, UserLoginSession.revoked_at.is_(None))
            .values(revoked_at=now, revoked_reason=reason)
        )
        result = await db.execute(stmt)
        await db.commit()
        return int(result.rowcount or 0)  # type: ignore[attr-defined]

    async def create_session(
        self,
        db: AsyncSession,
        *,
        user_id: uuid.UUID,
        role: UserRole,
        device_key: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
        remember_me: bool = True,
    ) -> tuple[UserLoginSession, str]:
        """Create (or re-login) the session for a device and return the raw refresh token."""
        now = datetime.now(UTC)
        normalized_device_key = (device_key or "").strip() or f"auto-{uuid.uuid4().hex}"
        raw_token = generate_refresh_token()
        token_hash = hash_refresh_token(raw_token)
        expire_days = (
            settings.REFRESH_TOKEN_EXPIRE_DAYS
            if remember_me
            else settings.REFRESH_TOKEN_SHORT_EXPIRE_DAYS
        )
        expires_at = now + timedelta(days=expire_days)

        existing = await self._get_by_device(
            db,
            user_id=user_id,
            device_key=normalized_device_key,
            for_update=True,
        )
        if existing is not None:
            await self._update_on_login(
                db,
                existing,
                new_hash=token_hash,
                now=now,
                expires_at=expires_at,
                remember_me=remember_me,
                role=role,
                user_agent=user_agent,
                ip_address=ip_address,
            )
            session = existing
        else:
            session = UserLoginSession(
                user_id=user_id,
                role=role,
                device_key=normalized_device_key,
                refresh_token_hash=token_hash,
                previous_refresh_token_hash=None,
                login_time=now,
                last_used_at=now,
                expires_at=expires_at,
                remember_me=remember_me,
                revoked_at=None,
                revoked_reason=None,
                user_agent=user_agent,
                ip_address=ip_address,
            )
            db.add(session)
            try:
                await db.commit()
            except IntegrityError:
                # Concurrent login for the same device: update the winner's row.
                await db.rollback()
                existing = await self._get_by_device(
                    db,
                    user_id=user_id,
                    device_key=normalized_device_key,
                    for_update=True,
                )
                if existing is None:
                    raise
                await self._update_on_login(
                    db,
                    existing,
                    new_hash=token_hash,
                    now=now,
                    expires_at=expires_at,
                    remember_me=remember_me,
                    role=role,
                    user_agent=user_agent,
                    ip_address=ip_address,
                )
                session = existing
            else:
                await db.refresh(session)

        await self.cleanup_expired(db)
        return session, raw_token

    async def _update_on_login(
        self,
        db: AsyncSession,
        existing: UserLoginSession,
        *,
        new_hash: str,
        now: datetime,
        expires_at: datetime,
        remember_me: bool,
        role: UserRole,
        user_agent: str | None,
        ip_address: str | None,
    ) -> None:
        stmt = (
            update(UserLoginSession)
            .where(UserLoginSession.id == existing.id)
            .values(
                role=role,
                previous_refresh_token_hash=existing.refresh_token_hash,
                refresh_token_hash=new_hash,
                login_time=now,
                last_used_at=now,
                expires_at=expires_at,
                remember_me=remember_me,
                revoked_at=None,
                revoked_reason=None,
                user_agent=user_agent,
                ip_address=ip_address,
            )
        )
        await db.execute(stmt)
        await db.commit()

    async def get_session_for_refresh(
        self,
        db: AsyncSession,
        *,
        raw_token: str,
    ) -> UserLoginSession:
        """Resolve a presented refresh token to a live session.

        Raises:
            RefreshTokenReusedError: If the token was already rotated.
            InvalidRefreshTokenError: If the token is unknown, revoked, or expired.
        """
        now = datetime.now(UTC)
        presented_hash = hash_refresh_token(raw_token)
        session = await self._get_by_token_hash(db, presented_hash)
        if session is not None:
            if session.revoked_at is not None or session.expires_at <= now:
                raise InvalidRefreshTokenError(INVALID_REFRESH_TOKEN_ERROR_DETAIL)
            return session

        reused = await self._get_by_previous_token_hash(db, presented_hash)
        if reused is not None:
            await self._handle_reuse(db, reused, now=now)
            raise RefreshTokenReusedError(INVALID_REFRESH_TOKEN_ERROR_DETAIL)
        raise InvalidRefreshTokenError(INVALID_REFRESH_TOKEN_ERROR_DETAIL)

    async def rotate(
        self,
        db: AsyncSession,
        session: UserLoginSession,
        *,
        presented_raw_token: str,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[UserLoginSession, str]:
        """Rotate a live session's refresh token atomically and return the new raw token."""
        now = datetime.now(UTC)
        presented_hash = hash_refresh_token(presented_raw_token)
        new_raw_token = generate_refresh_token()
        new_hash = hash_refresh_token(new_raw_token)
        expire_days = (
            settings.REFRESH_TOKEN_EXPIRE_DAYS
            if session.remember_me
            else settings.REFRESH_TOKEN_SHORT_EXPIRE_DAYS
        )
        expires_at = now + timedelta(days=expire_days)
        effective_user_agent = user_agent if user_agent is not None else session.user_agent
        effective_ip = ip_address if ip_address is not None else session.ip_address

        stmt = (
            update(UserLoginSession)
            .where(
                UserLoginSession.id == session.id,
                UserLoginSession.refresh_token_hash == presented_hash,
                UserLoginSession.revoked_at.is_(None),
                UserLoginSession.expires_at > now,
            )
            .values(
                previous_refresh_token_hash=presented_hash,
                refresh_token_hash=new_hash,
                last_used_at=now,
                expires_at=expires_at,
                user_agent=effective_user_agent,
                ip_address=effective_ip,
            )
        )
        result = await db.execute(stmt)
        if int(result.rowcount or 0) == 0:  # type: ignore[attr-defined]
            await self._handle_reuse(db, session, now=now)
            raise RefreshTokenReusedError(INVALID_REFRESH_TOKEN_ERROR_DETAIL)
        await db.commit()
        return session, new_raw_token

    async def _handle_reuse(
        self,
        db: AsyncSession,
        session: UserLoginSession,
        *,
        now: datetime,
    ) -> None:
        logger.warning(
            "Refresh token reuse detected (session_id=%s user_id=%s)",
            session.id,
            session.user_id,
        )
        if settings.REFRESH_REUSE_REVOKES_SESSION:
            await self._revoke_where(
                db,
                UserLoginSession.id == session.id,
                reason="reuse",
                now=now,
            )

    async def revoke_by_id(
        self,
        db: AsyncSession,
        session_id: int,
        *,
        reason: str = "logout",
    ) -> bool:
        """Revoke a single session by its primary key."""
        session = await db.get(UserLoginSession, session_id)
        if session is None or session.revoked_at is not None:
            return False
        revoked = await self._revoke_where(
            db,
            UserLoginSession.id == session_id,
            reason=reason,
            now=datetime.now(UTC),
        )
        return revoked > 0

    async def revoke_by_token(
        self,
        db: AsyncSession,
        raw_token: str,
        *,
        reason: str = "logout",
    ) -> bool:
        """Revoke the session owning a current or previous refresh token."""
        token_hash = hash_refresh_token(raw_token)
        stmt = (
            select(UserLoginSession)
            .where(
                or_(
                    UserLoginSession.refresh_token_hash == token_hash,
                    UserLoginSession.previous_refresh_token_hash == token_hash,
                )
            )
            .order_by(UserLoginSession.id)
        )
        session = await db.scalar(stmt)
        if session is None:
            return False
        revoked = await self._revoke_where(
            db,
            UserLoginSession.id == session.id,
            reason=reason,
            now=datetime.now(UTC),
        )
        return revoked > 0

    async def revoke_all_for_user(
        self,
        db: AsyncSession,
        user_id: uuid.UUID,
        *,
        role: UserRole | None = None,
        reason: str = "password_change",
    ) -> int:
        """Revoke every active session for a user (optionally scoped to a role)."""
        criteria: list[Any] = [
            UserLoginSession.user_id == user_id,
            UserLoginSession.revoked_at.is_(None),
        ]
        if role is not None:
            criteria.append(UserLoginSession.role == role)
        stmt = (
            update(UserLoginSession)
            .where(*criteria)
            .values(revoked_at=datetime.now(UTC), revoked_reason=reason)
        )
        result = await db.execute(stmt)
        await db.commit()
        return int(result.rowcount or 0)  # type: ignore[attr-defined]

    async def cleanup_expired(
        self,
        db: AsyncSession,
        *,
        grace_hours: int | None = None,
    ) -> int:
        """Delete sessions expired (or revoked) beyond the retention grace period."""
        hours = (
            grace_hours
            if grace_hours is not None
            else settings.REFRESH_SESSION_CLEANUP_GRACE_HOURS
        )
        cutoff = datetime.now(UTC) - timedelta(hours=hours)
        stmt = delete(UserLoginSession).where(
            or_(
                UserLoginSession.expires_at < cutoff,
                and_(
                    UserLoginSession.revoked_at.is_not(None),
                    UserLoginSession.revoked_at < cutoff,
                ),
            )
        )
        result = await db.execute(stmt)
        await db.commit()
        return int(result.rowcount or 0)  # type: ignore[attr-defined]


login_session_service = LoginSessionService()
