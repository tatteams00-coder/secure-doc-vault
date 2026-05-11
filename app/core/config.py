"""
Application Configuration
"""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Database
    DATABASE_URL: str

    # These are used by docker-compose but we need to accept them
    POSTGRES_USER: str = "vaultuser"
    POSTGRES_PASSWORD: str = "vaultpassword"
    POSTGRES_DB: str = "securedocs"

    # Auth
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60

    # Encryption
    ENCRYPTION_KEY: str

    # App
    APP_ENV: str = "production"
    APP_DEBUG: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",  # ignore any extra env vars not defined here
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings: Settings = get_settings()