"""Environment-driven configuration for TrustVault."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str | None
    db_path: Path
    storage_dir: Path
    session_ttl_hours: int
    max_upload_bytes: int
    secure_cookies: bool
    admin_email: str | None
    admin_password: str | None
    admin_name: str


def get_settings() -> Settings:
    db_url = os.getenv("DATABASE_URL")
    if db_url and db_url.startswith("postgres://"):
        # Normalize legacy Heroku/Render scheme for psycopg v3
        db_url = "postgresql://" + db_url[len("postgres://") :]

    db_path = Path(os.getenv("TRUSTVAULT_DB_PATH", str(BASE_DIR / "data" / "trustvault.db"))).resolve()
    storage_dir = Path(os.getenv("TRUSTVAULT_STORAGE_DIR", str(BASE_DIR / "data" / "blobs"))).resolve()
    ttl_hours = max(1, int(os.getenv("TRUSTVAULT_SESSION_TTL_HOURS", "24")))
    max_mb = max(1, int(os.getenv("TRUSTVAULT_MAX_UPLOAD_MB", "25")))
    secure_cookies = _parse_bool(os.getenv("TRUSTVAULT_SECURE_COOKIES"), default=False)

    return Settings(
        database_url=db_url or None,
        db_path=db_path,
        storage_dir=storage_dir,
        session_ttl_hours=ttl_hours,
        max_upload_bytes=max_mb * 1024 * 1024,
        secure_cookies=secure_cookies,
        admin_email=os.getenv("TRUSTVAULT_ADMIN_EMAIL"),
        admin_password=os.getenv("TRUSTVAULT_ADMIN_PASSWORD"),
        admin_name=os.getenv("TRUSTVAULT_ADMIN_NAME", "Security Admin"),
    )
