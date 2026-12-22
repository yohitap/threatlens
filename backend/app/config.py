
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# Absolute paths based on the backend directory.
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


class Settings(BaseSettings):
    """
    Central application configuration.

    Values can be supplied through environment variables
    or a local .env file.

    Sensitive credentials must never be committed to Git.
    """

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --------------------------------------------------
    # Application
    # --------------------------------------------------

    app_name: str = "ThreatLens"
    app_version: str = "0.1.0"

    environment: Literal[
        "development", "testing", "production"
    ] = "development"

    debug: bool = False

    # --------------------------------------------------
    # API
    # --------------------------------------------------

    api_prefix: str = "/api/v1"

    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )

    # --------------------------------------------------
    # Database
    # --------------------------------------------------

    database_url: str = (
        f"sqlite:///{DATA_DIR / 'threatlens.db'}"
    )

    # --------------------------------------------------
    # Evidence and log ingestion
    # --------------------------------------------------

    evidence_storage_dir: Path = (
        DATA_DIR / "evidence"
    )

    max_upload_size_mb: int = Field(
        default=10,
        ge=1,
        le=100,
    )

    allowed_log_extensions: list[str] = Field(
        default_factory=lambda: [
            ".csv",
            ".json",
            ".log",
        ]
    )

    # --------------------------------------------------
    # Detection engine
    # --------------------------------------------------

    brute_force_threshold: int = Field(
        default=5,
        ge=2,
        le=1000,
    )

    brute_force_window_minutes: int = Field(
        default=5,
        ge=1,
        le=1440,
    )

    correlation_window_minutes: int = Field(
        default=30,
        ge=1,
        le=1440,
    )

    # --------------------------------------------------
    # AI configuration
    # --------------------------------------------------

    ai_provider: Literal[
        "disabled",
        "openai",
        "compatible",
    ] = "disabled"

    ai_api_key: SecretStr | None = None

    ai_model: str = ""

    ai_base_url: str | None = None

    ai_timeout_seconds: int = Field(
        default=30,
        ge=5,
        le=120,
    )

    max_agent_tool_calls: int = Field(
        default=8,
        ge=1,
        le=30,
    )

    # --------------------------------------------------
    # Privacy
    # --------------------------------------------------

    privacy_mode: Literal[
        "local",
        "external",
    ] = "local"

    require_external_ai_consent: bool = True

    redact_emails: bool = True
    redact_ip_addresses: bool = True
    redact_usernames: bool = True

    # --------------------------------------------------
    # Audit
    # --------------------------------------------------

    audit_logging_enabled: bool = True

    @field_validator("api_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError(
                "API prefix must begin with '/'"
            )

        return value.rstrip("/")

    @field_validator("allowed_log_extensions")
    @classmethod
    def validate_extensions(
        cls,
        values: list[str],
    ) -> list[str]:
        if not values:
            raise ValueError(
                "At least one log extension is required"
            )

        normalized = []

        for extension in values:
            extension = extension.lower().strip()

            if not extension.startswith("."):
                raise ValueError(
                    "Log extensions must begin with '.'"
                )

            normalized.append(extension)

        return list(dict.fromkeys(normalized))

    @model_validator(mode="after")
    def validate_ai_configuration(self):
        if self.privacy_mode == "local":
            if self.ai_provider != "disabled":
                raise ValueError(
                    "Local privacy mode cannot use "
                    "an external AI provider"
                )

        if self.ai_provider != "disabled":
            if not self.ai_model:
                raise ValueError(
                    "AI model must be configured"
                )

            if self.ai_api_key is None:
                raise ValueError(
                    "AI API key is required"
                )

        if self.ai_provider == "compatible":
            if not self.ai_base_url:
                raise ValueError(
                    "Compatible AI provider requires "
                    "an API base URL"
                )

        if self.environment == "production":
            if self.debug:
                raise ValueError(
                    "Debug mode must be disabled "
                    "in production"
                )

            if self.database_url.startswith(
                "sqlite:"
            ):
                raise ValueError(
                    "Production requires a "
                    "non-SQLite database"
                )

        return self

    @property
    def max_upload_size_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def is_external_ai_enabled(self) -> bool:
        return (
            self.privacy_mode == "external"
            and self.ai_provider != "disabled"
        )

    def prepare_directories(self) -> None:
        """
        Create application data directories.

        Call this during application startup,
        not automatically during import.
        """
        self.evidence_storage_dir.mkdir(
            parents=True,
            exist_ok=True,
        )


@lru_cache
def get_settings() -> Settings:
    """
    Return a cached settings instance.

    FastAPI dependencies can reuse this function.
    """
    return Settings()
