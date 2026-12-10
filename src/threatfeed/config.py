"""Application settings, loaded from environment variables and `.env`."""

import ipaddress
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", populate_by_name=True)

    postgres_user: str = "threatfeed"
    postgres_password: str = "threatfeed"
    postgres_db: str = "threatfeed"
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    # Hosted Postgres (Neon) requires TLS; psycopg defaults to 'prefer', which would fall
    # back to plaintext without a warning. 'require' makes the connection fail loudly instead.
    postgres_sslmode: str | None = None

    # Required only to ingest, so the API and the tests run without it. Get one at auth.abuse.ch.
    # `URLHAUS_AUTH_KEY` is still accepted as the pre-ThreatFox name.
    abusech_auth_key: str | None = Field(
        default=None,
        repr=False,
        validation_alias=AliasChoices("ABUSECH_AUTH_KEY", "URLHAUS_AUTH_KEY"),
    )
    # Export filename inside the URLhaus v2 files API. Restricted: the key goes in the same path.
    urlhaus_export: str = Field(default="recent.csv", pattern=r"^[a-z0-9_]+\.csv$")

    # Optional GeoIP databases (MaxMind GeoLite2 or DB-IP Lite). Absent means no enrichment.
    geoip_country_db: Path | None = None
    geoip_asn_db: Path | None = None

    # Celery broker and scheduling defaults (UTC).
    redis_url: str = "redis://localhost:6379/0"
    check_cache_ttl_seconds: int = Field(default=300, ge=1)
    rate_limit_per_minute: int = Field(default=120, ge=1)
    rate_limit_logs_per_minute: int = Field(default=5, ge=1)
    auth_failure_per_minute: int = Field(default=10, ge=1)

    # Comma-separated IPs or CIDRs whose X-Forwarded-For / X-Forwarded-Proto are believed.
    # Empty means no proxy is trusted, not even localhost; the server disables proxy headers.
    trusted_proxies: str = ""

    @field_validator("trusted_proxies")
    @classmethod
    def _validate_trusted_proxies(cls, value: str) -> str:
        entries = [entry.strip() for entry in value.split(",") if entry.strip()]
        for entry in entries:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid trusted proxy {entry!r}: {exc}") from exc
        return ",".join(entries)

    urlhaus_interval_minutes: int = Field(default=60, ge=1)
    blocklist_de_interval_minutes: int = Field(default=60, ge=1)
    phishtank_interval_hours: int = Field(default=6, ge=1)
    certpl_interval_hours: int = Field(default=6, ge=1)
    threatfox_schedule_hour: int = Field(default=0, ge=0, le=23)
    threatfox_schedule_minute: int = Field(default=30, ge=0, le=59)

    @property
    def database_url(self) -> str:
        """SQLAlchemy DSN: postgresql+psycopg://user:password@host:port/db"""
        password = quote(self.postgres_password, safe="")
        url = (
            f"postgresql+psycopg://{self.postgres_user}:{password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )
        if self.postgres_sslmode:
            url = f"{url}?sslmode={self.postgres_sslmode}"
        return url


@lru_cache
def get_settings() -> Settings:
    return Settings()
