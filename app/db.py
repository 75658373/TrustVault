"""Database abstraction and migration runner supporting SQLite and PostgreSQL."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import Settings

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_pg_sql(sql: str) -> str:
    return sql.replace("?", "%s")


class DbCursor:
    """Thin uniform query wrapper over an active SQLite or PostgreSQL connection."""

    def __init__(self, backend: str, conn: Any) -> None:
        self.backend = backend
        self._conn = conn

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
        if self.backend == "sqlite":
            cur = self._conn.execute(sql, params)
            return cur.rowcount
        cur = self._conn.execute(_to_pg_sql(sql), params)
        return cur.rowcount

    def query_one(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        if self.backend == "sqlite":
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row is not None else None
        row = self._conn.execute(_to_pg_sql(sql), params).fetchone()
        return dict(row) if row is not None else None

    def query_all(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        if self.backend == "sqlite":
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]
        rows = self._conn.execute(_to_pg_sql(sql), params).fetchall()
        return [dict(r) for r in rows]


class Database:
    """Thread-safe database gateway with explicit migrations and atomic audit locking."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.backend = "postgres" if settings.database_url else "sqlite"
        self._sqlite_lock = threading.RLock()
        if self.backend == "sqlite":
            settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        settings.storage_dir.mkdir(parents=True, exist_ok=True)

    def _connect_sqlite(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.settings.db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _connect_postgres(self) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(
            self.settings.database_url,
            row_factory=dict_row,
            autocommit=True,
        )

    @contextmanager
    def connection(self) -> Iterator[DbCursor]:
        if self.backend == "sqlite":
            with self._sqlite_lock:
                conn = self._connect_sqlite()
                try:
                    yield DbCursor("sqlite", conn)
                finally:
                    conn.close()
        else:
            conn = self._connect_postgres()
            try:
                yield DbCursor("postgres", conn)
            finally:
                conn.close()

    @contextmanager
    def transaction(self, *, immediate: bool = False, lock_audit: bool = False) -> Iterator[DbCursor]:
        if self.backend == "sqlite":
            with self._sqlite_lock:
                conn = self._connect_sqlite()
                try:
                    conn.execute("BEGIN IMMEDIATE" if (immediate or lock_audit) else "BEGIN")
                    yield DbCursor("sqlite", conn)
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
                finally:
                    conn.close()
        else:
            conn = self._connect_postgres()
            try:
                conn.execute("BEGIN")
                if lock_audit:
                    conn.execute("LOCK TABLE audit_logs IN EXCLUSIVE MODE")
                yield DbCursor("postgres", conn)
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def query_one(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        with self.connection() as db:
            return db.query_one(sql, params)

    def query_all(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        with self.connection() as db:
            return db.query_all(sql, params)

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
        with self.transaction(immediate=True) as db:
            return db.execute(sql, params)

    def migrate(self) -> list[str]:
        """Apply pending SQL migrations in filename order and return newly applied versions."""
        migration_folder = MIGRATIONS_DIR / self.backend
        files = sorted(migration_folder.glob("*.sql"))
        applied_now: list[str] = []

        if self.backend == "sqlite":
            with self._sqlite_lock:
                conn = self._connect_sqlite()
                try:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS schema_migrations (
                            version TEXT PRIMARY KEY,
                            applied_at TEXT NOT NULL
                        )
                        """
                    )
                    existing = {
                        row["version"]
                        for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                    }
                    for path in files:
                        version = path.name
                        if version in existing:
                            continue
                        sql_text = path.read_text(encoding="utf-8")
                        conn.executescript(sql_text)
                        conn.execute(
                            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                            (version, utc_now_iso()),
                        )
                        applied_now.append(version)
                finally:
                    conn.close()
        else:
            conn = self._connect_postgres()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version TEXT PRIMARY KEY,
                        applied_at TEXT NOT NULL
                    )
                    """
                )
                existing = {
                    row["version"]
                    for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                for path in files:
                    version = path.name
                    if version in existing:
                        continue
                    sql_text = path.read_text(encoding="utf-8")
                    conn.execute("BEGIN")
                    try:
                        conn.execute(sql_text)
                        conn.execute(
                            "INSERT INTO schema_migrations (version, applied_at) VALUES (%s, %s)",
                            (version, utc_now_iso()),
                        )
                        conn.execute("COMMIT")
                        applied_now.append(version)
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
            finally:
                conn.close()

        return applied_now
