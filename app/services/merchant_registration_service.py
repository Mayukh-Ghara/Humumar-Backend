import hashlib
import hmac
import json
import logging
import secrets
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis
from redis.exceptions import WatchError

from app.core.config import settings
from app.core.exceptions import BusinessError
from app.core.phone import normalize_indian_mobile
from app.services.otp import OtpSender, generate_otp_code

logger = logging.getLogger(__name__)

MERCHANT_REGISTER_PURPOSE = "merchant_register"
MOBILE_PROOF_PREFIX = "mp_"


def format_otp_sms_message(*, code: str, ttl_seconds: int) -> str:
    """Format the configurable SMS OTP template (DLT-ready)."""
    minutes = max(1, (ttl_seconds + 59) // 60)
    return settings.SMS_OTP_TEMPLATE_TEXT.format(code=code, minutes=minutes)


def compute_reg_otp_hmac(mobile: str, code: str) -> str:
    """Compute HMAC-SHA256 hex digest scoped to registration purpose and mobile."""
    key = settings.OTP_HMAC_SECRET.encode("utf-8")
    message = f"{MERCHANT_REGISTER_PURPOSE}:{mobile}:{code}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_reg_otp_hmac(mobile: str, code: str, expected_hash: str) -> bool:
    """Compare a registration OTP against its stored HMAC digest in constant time."""
    candidate_hash = compute_reg_otp_hmac(mobile, code)
    return hmac.compare_digest(candidate_hash, expected_hash)


def hash_mobile_proof_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest used to store and look up a mobile proof token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class MerchantRegistrationRedisService:
    """Redis-backed OTP, rate limiting, proof tokens, and upload tracking for registration."""

    def __init__(self, redis: Redis) -> None:
        self.redis = redis

    # -- keys --------------------------------------------------------------

    def _otp_key(self, mobile: str) -> str:
        return f"otp:{MERCHANT_REGISTER_PURPOSE}:{mobile}"

    def _cooldown_key(self, mobile: str) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:cooldown:{mobile}"

    def _mobile_hourly_key(self, mobile: str) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:mobile:{mobile}"

    def _ip_hourly_key(self, ip_address: str) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:ip:{ip_address}"

    def _daily_global_key(self, now: datetime) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:daily:{now.strftime('%Y-%m-%d')}"

    def _availability_ip_key(self, ip_address: str) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:avail:ip:{ip_address}"

    def _register_ip_key(self, ip_address: str) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:submit:ip:{ip_address}"

    def _upload_ip_key(self, ip_address: str) -> str:
        return f"ratelimit:{MERCHANT_REGISTER_PURPOSE}:upload:ip:{ip_address}"

    def _proof_key(self, token_hash: str) -> str:
        return f"proof:{MERCHANT_REGISTER_PURPOSE}:{token_hash}"

    def _active_proof_key(self, mobile: str) -> str:
        return f"proof_active:{MERCHANT_REGISTER_PURPOSE}:{mobile}"

    def _proof_uploads_key(self, token_hash: str) -> str:
        return f"proof_uploads:{MERCHANT_REGISTER_PURPOSE}:{token_hash}"

    def _proof_upload_count_key(self, token_hash: str) -> str:
        return f"proof_upload_count:{MERCHANT_REGISTER_PURPOSE}:{token_hash}"

    # -- rate limits -------------------------------------------------------

    async def _check_hourly_ip_limit(
        self,
        *,
        key: str,
        limit: int,
        detail: str,
    ) -> None:
        count = await self.redis.incr(key)
        if count == 1:
            await self.redis.expire(key, 3600)
        if count > limit:
            ttl = await self.redis.ttl(key)
            raise BusinessError(
                status_code=429,
                code="RATE_LIMITED",
                detail=detail,
                headers={"Retry-After": str(max(1, ttl))},
            )

    async def check_availability_ip_limit(self, ip_address: str | None) -> None:
        if ip_address is None:
            return
        await self._check_hourly_ip_limit(
            key=self._availability_ip_key(ip_address),
            limit=settings.MERCHANT_REG_AVAILABILITY_MAX_REQUESTS_PER_IP_PER_HOUR,
            detail="Too many availability checks from this IP",
        )

    async def check_register_ip_limit(self, ip_address: str | None) -> None:
        if ip_address is None:
            return
        await self._check_hourly_ip_limit(
            key=self._register_ip_key(ip_address),
            limit=settings.MERCHANT_REGISTER_MAX_REQUESTS_PER_IP_PER_HOUR,
            detail="Too many registration attempts from this IP",
        )

    async def check_upload_ip_limit(self, ip_address: str | None) -> None:
        if ip_address is None:
            return
        await self._check_hourly_ip_limit(
            key=self._upload_ip_key(ip_address),
            limit=settings.UPLOAD_MAX_REQUESTS_PER_IP_PER_HOUR,
            detail="Too many image uploads from this IP",
        )

    async def _enforce_otp_request_limits(
        self,
        *,
        mobile: str,
        ip_address: str | None,
        now: datetime,
    ) -> None:
        cooldown_key = self._cooldown_key(mobile)
        if await self.redis.exists(cooldown_key):
            ttl = await self.redis.ttl(cooldown_key)
            raise BusinessError(
                status_code=429,
                code="OTP_COOLDOWN",
                detail="Please wait before requesting another OTP",
                headers={"Retry-After": str(max(1, ttl))},
            )

        if ip_address is not None:
            await self._check_hourly_ip_limit(
                key=self._ip_hourly_key(ip_address),
                limit=settings.MERCHANT_REG_OTP_MAX_REQUESTS_PER_IP_PER_HOUR,
                detail="Too many OTP requests from this IP",
            )

        mobile_key = self._mobile_hourly_key(mobile)
        mobile_count = await self.redis.incr(mobile_key)
        if mobile_count == 1:
            await self.redis.expire(mobile_key, 3600)
        if mobile_count > settings.MERCHANT_REG_OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR:
            ttl = await self.redis.ttl(mobile_key)
            raise BusinessError(
                status_code=429,
                code="OTP_RATE_LIMITED",
                detail="Too many OTP requests for this mobile number",
                headers={"Retry-After": str(max(1, ttl))},
            )

        daily_key = self._daily_global_key(now)
        daily_count = await self.redis.incr(daily_key)
        if daily_count == 1:
            await self.redis.expire(daily_key, 86400)
        if daily_count > settings.MERCHANT_REG_OTP_DAILY_GLOBAL_LIMIT:
            logger.warning(
                "ALERT: Merchant registration OTP daily global cap exceeded (%s/%s)",
                daily_count,
                settings.MERCHANT_REG_OTP_DAILY_GLOBAL_LIMIT,
            )
            raise BusinessError(
                status_code=503,
                code="OTP_DAILY_LIMIT_EXCEEDED",
                detail="OTP service is temporarily unavailable. Please try again later.",
            )

        await self.redis.set(
            cooldown_key,
            "1",
            ex=settings.MERCHANT_REG_OTP_RESEND_COOLDOWN_SECONDS,
        )

    # -- registration OTP lifecycle ----------------------------------------

    async def request_registration_otp(
        self,
        *,
        mobile: str,
        ip_address: str | None,
        sender: OtpSender,
    ) -> str:
        """Enforce limits, store HMAC-hashed registration OTP, and send SMS."""
        normalized_mobile = normalize_indian_mobile(mobile)
        now = datetime.now(UTC)

        await self._enforce_otp_request_limits(
            mobile=normalized_mobile,
            ip_address=ip_address,
            now=now,
        )

        ttl_seconds = settings.MERCHANT_REG_OTP_TTL_SECONDS
        expires_at = now + timedelta(seconds=ttl_seconds)
        code = generate_otp_code()
        code_hash = compute_reg_otp_hmac(normalized_mobile, code)

        payload: dict[str, str | int] = {
            "code_hash": code_hash,
            "attempts": 0,
            "expires_at": expires_at.isoformat(),
            "created_at": now.isoformat(),
            "purpose": MERCHANT_REGISTER_PURPOSE,
        }
        await self.redis.set(
            self._otp_key(normalized_mobile),
            json.dumps(payload),
            ex=ttl_seconds,
        )
        await sender.send_otp(recipient=normalized_mobile, channel="mobile", code=code)
        return normalized_mobile

    async def verify_registration_otp_and_issue_proof(
        self,
        *,
        mobile: str,
        code: str,
    ) -> str:
        """Verify registration OTP atomically and issue a single-use proof token."""
        normalized_mobile = normalize_indian_mobile(mobile)
        otp_key = self._otp_key(normalized_mobile)
        invalid_exc = BusinessError(
            status_code=401,
            code="OTP_INVALID",
            detail="Invalid or expired OTP",
            headers={"WWW-Authenticate": "Bearer"},
        )

        verified = False
        for _ in range(10):
            now = datetime.now(UTC)
            async with self.redis.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(otp_key)
                    raw = await pipe.get(otp_key)
                    if raw is None:
                        raise invalid_exc

                    try:
                        data = json.loads(raw)
                    except json.JSONDecodeError as exc:
                        pipe.multi()
                        pipe.delete(otp_key)
                        await pipe.execute()
                        raise invalid_exc from exc

                    if data.get("purpose") != MERCHANT_REGISTER_PURPOSE:
                        raise invalid_exc

                    expires_at = datetime.fromisoformat(data["expires_at"])
                    attempts = int(data.get("attempts", 0))
                    if expires_at <= now or attempts >= settings.MERCHANT_REG_OTP_MAX_ATTEMPTS:
                        pipe.multi()
                        pipe.delete(otp_key)
                        await pipe.execute()
                        raise invalid_exc

                    if not verify_reg_otp_hmac(normalized_mobile, code, str(data["code_hash"])):
                        attempts += 1
                        data["attempts"] = attempts
                        ttl = await pipe.ttl(otp_key)
                        pipe.multi()
                        if attempts >= settings.MERCHANT_REG_OTP_MAX_ATTEMPTS:
                            pipe.delete(otp_key)
                        else:
                            pipe.set(otp_key, json.dumps(data), ex=max(ttl, 1))
                        await pipe.execute()
                        raise invalid_exc

                    pipe.multi()
                    pipe.delete(otp_key)
                    await pipe.execute()
                    verified = True
                    break
                except WatchError:
                    continue

        if not verified:
            raise invalid_exc

        return await self._issue_proof_token(normalized_mobile)

    async def _issue_proof_token(self, normalized_mobile: str) -> str:
        """Create a new proof token for ``normalized_mobile`` and revoke any prior one."""
        raw_token = f"{MOBILE_PROOF_PREFIX}{secrets.token_urlsafe(32)}"
        token_hash = hash_mobile_proof_token(raw_token)
        ttl_seconds = settings.MERCHANT_REG_PROOF_TTL_SECONDS

        active_key = self._active_proof_key(normalized_mobile)
        previous_hash = await self.redis.get(active_key)

        async with self.redis.pipeline(transaction=True) as pipe:
            if previous_hash:
                prev_str = (
                    previous_hash.decode("utf-8")
                    if isinstance(previous_hash, bytes)
                    else str(previous_hash)
                )
                pipe.delete(self._proof_key(prev_str))
                pipe.delete(self._proof_uploads_key(prev_str))
                pipe.delete(self._proof_upload_count_key(prev_str))
            pipe.set(self._proof_key(token_hash), normalized_mobile, ex=ttl_seconds)
            pipe.set(active_key, token_hash, ex=ttl_seconds)
            await pipe.execute()

        return raw_token

    # -- proof token & upload tracking ------------------------------------

    async def require_valid_proof_for_upload(self, raw_token: str | None) -> tuple[str, int]:
        """Validate ``X-Mobile-Proof-Token`` for upload and return ``(token_hash, ttl)``."""
        invalid_exc = BusinessError(
            status_code=401,
            code="INVALID_PROOF_TOKEN",
            detail="Invalid or expired mobile proof token",
        )
        if not raw_token or not raw_token.startswith(MOBILE_PROOF_PREFIX):
            raise invalid_exc

        token_hash = hash_mobile_proof_token(raw_token)
        proof_key = self._proof_key(token_hash)
        mobile = await self.redis.get(proof_key)
        if mobile is None:
            raise invalid_exc
        ttl = await self.redis.ttl(proof_key)
        return token_hash, max(1, ttl)

    async def reserve_upload_slot(self, *, token_hash: str, ttl_seconds: int) -> None:
        """Atomically enforce max uploads per proof token."""
        count_key = self._proof_upload_count_key(token_hash)
        count = await self.redis.incr(count_key)
        if count == 1:
            await self.redis.expire(count_key, ttl_seconds)
        if count > settings.UPLOAD_MAX_FILES_PER_PROOF:
            await self.redis.decr(count_key)
            raise BusinessError(
                status_code=429,
                code="UPLOAD_LIMIT_EXCEEDED",
                detail=(
                    f"Maximum {settings.UPLOAD_MAX_FILES_PER_PROOF} uploads "
                    "allowed per verification session"
                ),
            )

    async def release_upload_slot(self, *, token_hash: str) -> None:
        """Rollback an upload slot reservation if storage fails."""
        await self.redis.decr(self._proof_upload_count_key(token_hash))

    async def record_uploaded_url(self, *, token_hash: str, url: str, ttl_seconds: int) -> None:
        """Record an uploaded image URL in the Redis set tied to the proof token."""
        uploads_key = self._proof_uploads_key(token_hash)
        await self.redis.sadd(uploads_key, url)  # type: ignore[misc]
        await self.redis.expire(uploads_key, ttl_seconds)

    async def verify_proof_for_registration(
        self,
        *,
        raw_token: str,
        expected_mobile: str,
        image_urls: list[str],
    ) -> str:
        """Verify proof token matches ``expected_mobile`` and uploaded image URLs belong to it.

        Returns ``token_hash`` on success.
        """
        not_verified_exc = BusinessError(
            status_code=400,
            code="MOBILE_NOT_VERIFIED",
            detail="Mobile number is not verified or verification token has expired",
        )
        if not raw_token or not raw_token.startswith(MOBILE_PROOF_PREFIX):
            raise not_verified_exc

        token_hash = hash_mobile_proof_token(raw_token)
        stored_mobile = await self.redis.get(self._proof_key(token_hash))
        if stored_mobile is None or stored_mobile != expected_mobile:
            raise not_verified_exc

        if image_urls:
            uploads_key = self._proof_uploads_key(token_hash)
            for url in image_urls:
                is_member = await self.redis.sismember(uploads_key, url)  # type: ignore[misc]
                if not is_member:
                    raise BusinessError(
                        status_code=400,
                        code="INVALID_IMAGE_URL",
                        detail="Image URL was not uploaded with this verification token",
                    )

        return token_hash

    async def consume_proof_token(self, *, token_hash: str, mobile: str) -> None:
        """Delete proof token and associated upload tracking keys after registration commit."""
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.delete(self._proof_key(token_hash))
            pipe.delete(self._active_proof_key(mobile))
            pipe.delete(self._proof_uploads_key(token_hash))
            pipe.delete(self._proof_upload_count_key(token_hash))
            await pipe.execute()
