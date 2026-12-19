from abc import ABC, abstractmethod

import httpx

from app.core.config import settings
from app.core.exceptions import BusinessError


class CaptchaVerificationError(BusinessError):
    """Raised when CAPTCHA verification fails."""

    def __init__(self, detail: str = "CAPTCHA verification failed") -> None:
        super().__init__(
            status_code=400,
            code="CAPTCHA_FAILED",
            detail=detail,
        )


class CaptchaVerifier(ABC):
    """Abstract interface for verifying anti-bot CAPTCHA tokens."""

    @abstractmethod
    async def verify(self, token: str | None, *, remote_ip: str | None = None) -> None:
        """Verify the client CAPTCHA token or raise :class:`CaptchaVerificationError`."""


class NoOpCaptchaVerifier(CaptchaVerifier):
    """Development/test CAPTCHA verifier used when no CAPTCHA secret is configured."""

    def __init__(self) -> None:
        if settings.is_production:
            raise RuntimeError("NoOpCaptchaVerifier cannot be used in 'production' environment")
        if settings.CAPTCHA_SECRET_KEY.strip():
            raise RuntimeError("NoOpCaptchaVerifier cannot be used when CAPTCHA_SECRET_KEY is set")

    async def verify(self, token: str | None, *, remote_ip: str | None = None) -> None:
        return None


class TurnstileCaptchaVerifier(CaptchaVerifier):
    """Cloudflare Turnstile CAPTCHA verifier."""

    def __init__(
        self,
        *,
        secret_key: str,
        verify_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        if not secret_key.strip():
            raise RuntimeError("TurnstileCaptchaVerifier requires a non-empty CAPTCHA_SECRET_KEY")
        self._secret_key = secret_key
        self._verify_url = verify_url or settings.CAPTCHA_VERIFY_URL
        self._timeout = timeout_seconds or settings.CAPTCHA_TIMEOUT_SECONDS

    async def verify(self, token: str | None, *, remote_ip: str | None = None) -> None:
        if not token or not token.strip():
            raise CaptchaVerificationError("Missing CAPTCHA token")

        payload: dict[str, str] = {
            "secret": self._secret_key,
            "response": token.strip(),
        }
        if remote_ip:
            payload["remoteip"] = remote_ip

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(self._verify_url, data=payload)
                response.raise_for_status()
                body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise CaptchaVerificationError("CAPTCHA verification unavailable") from exc

        if not isinstance(body, dict) or body.get("success") is not True:
            raise CaptchaVerificationError("CAPTCHA verification failed")


def get_captcha_verifier() -> CaptchaVerifier:
    """Instantiate the configured CAPTCHA verifier with production safety checks."""
    has_secret = bool(settings.CAPTCHA_SECRET_KEY.strip())
    if settings.is_production:
        if not settings.CAPTCHA_ENABLED or not has_secret:
            raise RuntimeError(
                "CAPTCHA_ENABLED=true and CAPTCHA_SECRET_KEY are required in production"
            )

    if not settings.CAPTCHA_ENABLED and not has_secret:
        return NoOpCaptchaVerifier()

    provider = settings.CAPTCHA_PROVIDER.strip().lower()
    if provider == "turnstile":
        return TurnstileCaptchaVerifier(secret_key=settings.CAPTCHA_SECRET_KEY)

    raise RuntimeError(f"Unsupported CAPTCHA_PROVIDER configured: {settings.CAPTCHA_PROVIDER!r}")
