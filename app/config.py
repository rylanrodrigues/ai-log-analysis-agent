"""This file reads environment settings such as the PostgreSQL connection URL."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "AI Log Analysis Agent"
    database_url: str = (
        "postgresql+psycopg://postgres:postgres@localhost:5432/log_analysis"
    )
    maximum_upload_records: int = 20_000

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()

