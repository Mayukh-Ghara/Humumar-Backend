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

    OTP_HMAC_SECRET: str = Field(min_length=32)
    OTP_EXPIRE_MINUTES: int = 5
    OTP_RESEND_COOLDOWN_SECONDS: int = 60
    OTP_MAX_ATTEMPTS: int = 5
    OTP_MAX_REQUESTS_PER_MOBILE_PER_HOUR: int = 5
    OTP_MAX_REQUESTS_PER_IP_PER_HOUR: int = 20
    SMS_PROVIDER: str = "console"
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
    LOGIN_RATELIMIT_WINDOW_SECONDS: int = 900

    # JWT blocklist for logout / token revocation
    JWT_BLOCKLIST_ENABLED: bool = True

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


settings = get_settings()
