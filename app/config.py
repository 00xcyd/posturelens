from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "PostureLens"
    environment: str = "development"
    secret_key: str = "dev-only-change-me"
    database_url: str = "sqlite+aiosqlite:///./posturelens.db"
    admin_email: str = "admin@example.com"
    admin_password: str = "change-me"
    session_cookie: str = "posturelens_session"
    secure_cookies: bool = False
    demo_mode: bool = True
    aws_region: str = "us-east-1"
    aws_profile: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
