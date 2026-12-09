"""Application configuration.

All settings are read from environment variables (prefix ``CA_``). Secrets are never
hard-coded: in production the process refuses to start when required secrets are
missing or still set to development placeholders.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "staging", "production"]

_DEV_PLACEHOLDER = "dev-insecure-change-me"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CA_", env_file=".env", extra="ignore")

    environment: Environment = "development"
    app_name: str = "CYBERAUDIT PRO"
    api_prefix: str = "/api/v1"

    database_url: str = "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit"
    redis_url: str = "redis://localhost:6379/0"

    # Secret used to derive the field-encryption key (Fernet) for MFA secrets etc.
    # Must be a urlsafe base64-encoded 32-byte key in staging/production.
    encryption_key: SecretStr = SecretStr(_DEV_PLACEHOLDER)

    # Sessions
    session_cookie_name: str = "ca_session"
    csrf_cookie_name: str = "ca_csrf"
    session_idle_timeout_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_timeout_hours: int = Field(default=12, ge=1, le=7 * 24)
    cookie_secure: bool = True
    cookie_domain: str | None = None

    # Origins allowed to perform state-changing requests (CSRF origin check + CORS).
    allowed_origins: list[str] = ["http://localhost:3000"]

    # Brute-force protection
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    rate_limit_backend: Literal["redis", "memory"] = "redis"
    login_rate_limit_per_minute: int = 10

    # MFA
    mfa_issuer: str = "CYBERAUDIT PRO"

    # Email
    smtp_host: str | None = None
    smtp_port: int = 1025
    smtp_from: str = "no-reply@cyberaudit.example.com"
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = False

    # Celery
    celery_task_always_eager: bool = False

    default_locale: Literal["ro", "en"] = "ro"

    # File storage for uploaded documents (authorization letters).
    #   local: files under storage_local_dir (development/test, single node only)
    #   s3:    any S3-compatible service (SeaweedFS in docker compose, S3 in production)
    storage_backend: Literal["local", "s3"] = "local"
    storage_local_dir: str = "var/storage"
    s3_endpoint_url: str | None = None
    s3_region: str = "us-east-1"
    s3_bucket: str = "cyberaudit-documents"
    s3_access_key: SecretStr | None = None
    s3_secret_key: SecretStr | None = None
    upload_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)

    @model_validator(mode="after")
    def _enforce_secure_defaults(self) -> Settings:
        if self.environment in ("staging", "production"):
            key = self.encryption_key.get_secret_value()
            if key == _DEV_PLACEHOLDER:
                raise ValueError("CA_ENCRYPTION_KEY must be set in staging/production")
            try:
                Fernet(key.encode())
            except (ValueError, TypeError):
                # Never derive a key from an arbitrary string outside development.
                raise ValueError(
                    "CA_ENCRYPTION_KEY must be a urlsafe base64-encoded 32-byte Fernet key"
                ) from None
            if not self.cookie_secure:
                raise ValueError("CA_COOKIE_SECURE must be true in staging/production")
            if not self.allowed_origins or any(
                not o.startswith("https://") or "*" in o for o in self.allowed_origins
            ):
                raise ValueError("Only explicit https origins are allowed in staging/production")
        return self

    @property
    def is_dev_like(self) -> bool:
        return self.environment in ("development", "test")


@lru_cache
def get_settings() -> Settings:
    return Settings()
