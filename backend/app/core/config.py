"""Application settings. All secrets come from environment variables only."""
from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    env: str = Field("development", alias="CYBERNOVA_ENV")
    database_url: str = Field("sqlite:///./cybernova.db", alias="DATABASE_URL")
    redis_url: str | None = Field(None, alias="REDIS_URL")
    secret_key: str = Field("", alias="SECRET_KEY")

    # OpenRouter
    openrouter_api_key: str | None = Field(None, alias="OPENROUTER_API_KEY")
    openrouter_base_url: str = Field("https://openrouter.ai/api/v1", alias="OPENROUTER_BASE_URL")
    openrouter_site_url: str = Field("http://localhost:5173", alias="OPENROUTER_SITE_URL")
    openrouter_app_name: str = Field("CYBERNOVA", alias="OPENROUTER_APP_NAME")
    default_model: str = Field("meta-llama/llama-3.3-70b-instruct:free", alias="CYBERNOVA_DEFAULT_MODEL")
    llm_timeout_s: float = Field(60.0, alias="LLM_TIMEOUT_S")
    llm_max_retries: int = Field(3, alias="LLM_MAX_RETRIES")

    # Web security
    cors_origins: str = Field("http://localhost:5173", alias="CORS_ORIGINS")
    cookie_secure: bool = Field(False, alias="COOKIE_SECURE")
    session_ttl_minutes: int = Field(480, alias="SESSION_TTL_MINUTES")
    rate_limit_per_minute: int = Field(240, alias="RATE_LIMIT_PER_MINUTE")
    login_rate_limit_per_minute: int = Field(10, alias="LOGIN_RATE_LIMIT_PER_MINUTE")
    max_failed_logins: int = Field(5, alias="MAX_FAILED_LOGINS")
    lockout_minutes: int = Field(15, alias="LOCKOUT_MINUTES")
    max_upload_bytes: int = Field(5_000_000, alias="MAX_UPLOAD_BYTES")

    # Workflow budgets
    workflow_max_steps: int = Field(14, alias="WORKFLOW_MAX_STEPS")
    workflow_time_budget_s: int = Field(300, alias="WORKFLOW_TIME_BUDGET_S")
    workflow_token_budget: int = Field(120_000, alias="WORKFLOW_TOKEN_BUDGET")

    # Bootstrap
    bootstrap_admin_email: str | None = Field(None, alias="BOOTSTRAP_ADMIN_EMAIL")
    bootstrap_admin_password: str | None = Field(None, alias="BOOTSTRAP_ADMIN_PASSWORD")
    seed_demo_data: bool = Field(False, alias="SEED_DEMO_DATA")

    @field_validator("env")
    @classmethod
    def _env(cls, v: str) -> str:
        return v.lower()

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip() and o.strip() != "*"]

    @property
    def openrouter_configured(self) -> bool:
        return bool(self.openrouter_api_key)

    @field_validator("database_url", mode="after")
    @classmethod
    def _normalise_db_url(cls, v: str) -> str:
        """Accept the URLs hosting providers hand out (Supabase, Render: postgres:// or postgresql://)."""
        for prefix in ("postgres://", "postgresql://"):
            if v.startswith(prefix):
                return "postgresql+psycopg://" + v[len(prefix):]
        return v

    def validate_for_runtime(self) -> None:
        """Fail fast on unsafe production configuration."""
        if self.is_production:
            if len(self.secret_key) < 32:
                raise RuntimeError("SECRET_KEY must be at least 32 characters in production")
            if not self.cookie_secure:
                raise RuntimeError("COOKIE_SECURE must be true in production")
            if self.database_url.startswith("sqlite"):
                raise RuntimeError("SQLite is not supported in production; use PostgreSQL")


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
