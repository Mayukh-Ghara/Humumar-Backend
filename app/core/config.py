from functools import lru_cache

from pydantic import Field, PostgresDsn
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Humumar-Backend"
    ENVIRONMENT: str = "development"
    DATABASE_URL: PostgresDsn
    ALLOWED_HOSTS: list[str] = ["localhost", "127.0.0.1"]
    CORS_ORIGINS: list[str] = []

    SECRET_KEY: str = Field(min_length=32)
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    REFRESH_TOKEN_SHORT_EXPIRE_DAYS: int = 1

    OTP_HMAC_SECRET: str = Field(min_length=32)
    OTP_EXPIRE_MINUTES: int = 5
    OTP_RESEND_COOLDOWN_SECONDS: int = 60
    OTP_MAX_ATTEMPTS: int = 5
    OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR: int = 5
    OTP_MAX_REQUESTS_PER_IP_PER_HOUR: int = 20
    SMS_PROVIDER: str = "console"
    EMAIL_PROVIDER: str = "console"
    MERCHANT_OTP_SENDER: str = "console"
    MERCHANT_OTP_TTL_SECONDS: int = 300
    MERCHANT_OTP_RESEND_COOLDOWN_SECONDS: int = 30
    MERCHANT_OTP_MAX_REQUESTS_PER_IDENTIFIER_PER_HOUR: int = 5
    MERCHANT_OTP_MAX_REQUESTS_PER_IP_PER_HOUR: int = 20
    DEFAULT_PHONE_REGION: str = "IN"
    MIN_CUSTOMER_AGE: int = 13

    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_MAX_CONNECTIONS: int = 10
    REDIS_OTP_TTL_SECONDS: int = 300
    REDIS_RATELIMIT_OTP_WINDOW_SECONDS: int = 3600
    REDIS_RATELIMIT_LOGIN_WINDOW_SECONDS: int = 900

    # Redis connection resilience (startup retry with exponential backoff)
    REDIS_CONNECT_MAX_RETRIES: int = 10
    REDIS_CONNECT_BASE_DELAY_SECONDS: float = 0.5
    REDIS_CONNECT_MAX_DELAY_SECONDS: float = 30.0

    # Login attempt rate limiting (failed auth attempts)
    LOGIN_MAX_ATTEMPTS_PER_IP: int = 5
    LOGIN_MAX_ATTEMPTS_PER_MOBILE: int = 5
    LOGIN_MAX_ATTEMPTS_PER_IDENTIFIER: int = 5
    LOGIN_RATELIMIT_WINDOW_SECONDS: int = 900

    # JWT blocklist for logout / token revocation (access tokens only;
    # refresh tokens are tracked in PostgreSQL via user_login_session)
    JWT_BLOCKLIST_ENABLED: bool = True

    # Refresh token sessions (PostgreSQL source of truth)
    REFRESH_SESSION_CLEANUP_GRACE_HOURS: int = 24
    REFRESH_REUSE_REVOKES_SESSION: bool = True

    # Merchant registration OTP & proof token
    MERCHANT_REG_OTP_TTL_SECONDS: int = 300
    MERCHANT_REG_OTP_RESEND_COOLDOWN_SECONDS: int = 45
    MERCHANT_REG_OTP_MAX_ATTEMPTS: int = 5
    MERCHANT_REG_OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR: int = 3
    MERCHANT_REG_OTP_MAX_REQUESTS_PER_IP_PER_HOUR: int = 15
    MERCHANT_REG_OTP_DAILY_GLOBAL_LIMIT: int = 1000
    MERCHANT_REG_PROOF_TTL_SECONDS: int = 600
    MERCHANT_REG_AVAILABILITY_MAX_REQUESTS_PER_IP_PER_HOUR: int = 60
    MERCHANT_REGISTER_MAX_REQUESTS_PER_IP_PER_HOUR: int = 20

    # SMS template settings (for India DLT)
    SMS_OTP_TEMPLATE_ID: str = ""
    SMS_OTP_TEMPLATE_TEXT: str = (
        "Your Humumar verification code is {code}. Valid for {minutes} minutes."
    )

    # CAPTCHA verification (Cloudflare Turnstile)
    CAPTCHA_ENABLED: bool = False
    CAPTCHA_PROVIDER: str = "turnstile"
    CAPTCHA_SECRET_KEY: str = ""
    CAPTCHA_VERIFY_URL: str = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    CAPTCHA_TIMEOUT_SECONDS: float = 5.0

    # Shop image uploads & storage backend
    UPLOAD_MAX_BYTES: int = 2 * 1024 * 1024
    UPLOAD_MAX_DIMENSION_PX: int = 1600
    UPLOAD_MAX_FILES_PER_PROOF: int = 6
    UPLOAD_MAX_REQUESTS_PER_IP_PER_HOUR: int = 30
    STORAGE_BACKEND: str = "local"
    UPLOAD_LOCAL_DIR: str = "uploads"
    UPLOAD_LOCAL_MOUNT_PATH: str = "/uploads"
    UPLOAD_PUBLIC_BASE_URL: str = ""
    S3_ENDPOINT_URL: str = ""
    S3_BUCKET: str = ""
    S3_ACCESS_KEY_ID: str = ""
    S3_SECRET_ACCESS_KEY: str = ""
    S3_REGION: str = "ap-south-1"

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


settings = get_settings()
