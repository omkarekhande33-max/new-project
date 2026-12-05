"""Database connection management and schema migration runner.

Supports SQLite (default local dev/testing) and PostgreSQL (production / Supabase
Transaction Pooler via DATABASE_URL).
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

from app.config import BASE_DIR, settings

try:
    import psycopg
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool

    HAS_PSYCOPG = True
    DBIntegrityError: tuple[type[BaseException], ...] = (sqlite3.IntegrityError, psycopg.IntegrityError)
except ImportError:  # pragma: no cover - optional until PostgreSQL driver is installed
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    ConnectionPool = None  # type: ignore[assignment]
    HAS_PSYCOPG = False
    DBIntegrityError = (sqlite3.IntegrityError,)

_PG_POOL: Any = None
_INSERT_RE = re.compile(r"^\s*INSERT\s+INTO\s+([a-zA-Z0-9_]+)\b", re.IGNORECASE)
_TABLES_WITHOUT_ID = {"admin_roles", "team_members"}


def is_postgres(db_path: Path | None = None) -> bool:
    return db_path is None and settings.database_url.startswith(("postgres://", "postgresql://"))


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")


def parse_iso(ts: str | datetime) -> datetime:
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class _PgCursorWrapper:
    """Wraps a psycopg cursor to expose sqlite3-compatible lastrowid & fetch methods."""

    def __init__(self, cursor: Any, lastrowid: int | None = None, rowcount: int | None = None) -> None:
        self._cur = cursor
        self.lastrowid = lastrowid
        self.rowcount = getattr(cursor, "rowcount", 0) if rowcount is None else rowcount

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cur.fetchall()

    def __getitem__(self, idx: int) -> Any:
        row = self._cur.fetchone()
        return list(row.values())[idx] if isinstance(row, dict) else row[idx]


class _PgRowDict(dict):
    """Dict row that supports both column-name lookup and integer index lookup."""

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class PgConnectionWrapper:
    """Translates sqlite3-style '?' placeholders and lastrowid to psycopg."""

    def __init__(self, raw_conn: Any) -> None:
        self._conn = raw_conn

    def _convert_sql(self, sql: str) -> tuple[str, bool]:
        pg_sql = sql.replace("?", "%s")
        pg_sql = re.sub(r"\bBEGIN\s+IMMEDIATE\s*;?", "BEGIN;", pg_sql, flags=re.IGNORECASE)
        match = _INSERT_RE.match(pg_sql)
        wants_id = False
        if match and "RETURNING" not in pg_sql.upper():
            table = match.group(1).lower()
            if table not in _TABLES_WITHOUT_ID:
                pg_sql = pg_sql.rstrip().rstrip(";") + " RETURNING id"
                wants_id = True
        return pg_sql, wants_id

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> _PgCursorWrapper:
        stripped = sql.strip().upper().rstrip(";")
        if stripped in {"BEGIN", "BEGIN IMMEDIATE", "COMMIT", "ROLLBACK"}:
            self._conn.execute(stripped if stripped != "BEGIN IMMEDIATE" else "BEGIN")
            return _PgCursorWrapper(None)

        pg_sql, wants_id = self._convert_sql(sql)
        cur = self._conn.execute(pg_sql, params)
        pg_rowcount = int(getattr(cur, "rowcount", 0) or 0)
        lastrowid = None
        if wants_id:
            row = cur.fetchone()
            if row is not None:
                lastrowid = int(row["id"] if isinstance(row, dict) else row[0])
        return _PgCursorWrapper(_WrappedRowCursor(cur), lastrowid=lastrowid, rowcount=pg_rowcount)

    def executescript(self, sql_script: str) -> None:
        for stmt in sql_script.split(";"):
            cleaned = stmt.strip()
            if cleaned:
                self._conn.execute(cleaned)

    def close(self) -> None:
        pass


class _WrappedRowCursor:
    def __init__(self, cur: Any) -> None:
        self._cur = cur
        self.rowcount = getattr(cur, "rowcount", 0)

    def fetchone(self) -> Any:
        row = self._cur.fetchone()
        return _PgRowDict(row) if isinstance(row, dict) else row

    def fetchall(self) -> list[Any]:
        return [_PgRowDict(r) if isinstance(r, dict) else r for r in self._cur.fetchall()]


def _get_pg_pool() -> Any:
    global _PG_POOL
    if _PG_POOL is None:
        if not HAS_PSYCOPG or ConnectionPool is None:
            raise RuntimeError(
                "PostgreSQL DATABASE_URL is configured, but psycopg is not installed. "
                "Run: pip install 'psycopg[binary]' psycopg-pool"
            )
        pool_cls: Any = ConnectionPool
        pool_kwargs: dict[str, Any] = {
            "row_factory": dict_row,
            "prepare_threshold": None,
            "autocommit": False,
            "keepalives": 1,
            "keepalives_idle": 30,
            "keepalives_interval": 10,
            "keepalives_count": 3,
        }
        # prepare_threshold=None is required for Supabase PgBouncer Transaction Pooler (port 6543).
        _PG_POOL = pool_cls(
            conninfo=settings.database_url,
            min_size=1,
            max_size=25,
            max_idle=120.0,
            max_lifetime=1800.0,
            check=pool_cls.check_connection,
            open=True,
            kwargs=pool_kwargs,
        )
    return _PG_POOL


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or settings.database_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


@contextmanager
def db_session(db_path: Path | None = None, immediate: bool = False) -> Generator[Any, None, None]:
    """Provide a transactional SQLite or PostgreSQL connection."""
    if is_postgres(db_path):
        pool = _get_pg_pool()
        with pool.connection() as raw_conn:
            wrapper = PgConnectionWrapper(raw_conn)
            try:
                yield wrapper
                raw_conn.commit()
            except Exception:
                try:
                    raw_conn.rollback()
                except Exception:
                    pass
                raise
        return

    conn = get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;" if immediate else "BEGIN;")
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        try:
            conn.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


def fetch_scalar(conn: Any, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
    row = conn.execute(sql, params).fetchone()
    return int(row[0]) if row is not None else 0


def inserted_id(cur: Any) -> int:
    val = getattr(cur, "lastrowid", None)
    if val is None:
        raise RuntimeError("Database cursor did not return an inserted row id.")
    return int(val)


def init_db(db_path: Path | None = None) -> None:
    if is_postgres(db_path):
        pool = _get_pg_pool()
        with pool.connection() as raw_conn:
            exists = raw_conn.execute("SELECT to_regclass('public.password_resets') AS tbl").fetchone()
            if not exists or exists["tbl"] is None:
                migration_file = BASE_DIR / "migrations" / "001_initial_postgres.sql"
                sql = migration_file.read_text(encoding="utf-8")
                for stmt in sql.split(";"):
                    cleaned = stmt.strip()
                    if cleaned:
                        raw_conn.execute(cleaned)
                raw_conn.execute("ALTER TABLE password_resets ENABLE ROW LEVEL SECURITY")

            sup_exists = raw_conn.execute("SELECT to_regclass('public.support_messages') AS tbl").fetchone()
            if not sup_exists or sup_exists["tbl"] is None:
                raw_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS support_messages (
                        id BIGSERIAL PRIMARY KEY,
                        user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        team_id BIGINT REFERENCES teams(id) ON DELETE SET NULL,
                        category TEXT NOT NULL DEFAULT 'general' CHECK (
                            category IN ('technical', 'challenge_issue', 'account_team', 'general')
                        ),
                        subject TEXT NOT NULL,
                        message TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'replied', 'closed')),
                        admin_reply TEXT NOT NULL DEFAULT '',
                        replied_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
                        replied_at TIMESTAMPTZ,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
                raw_conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_support_messages_user_created
                        ON support_messages (user_id, created_at DESC)
                    """
                )
            raw_conn.execute("ALTER TABLE support_messages ENABLE ROW LEVEL SECURITY")

            hint_exists = raw_conn.execute("SELECT to_regclass('public.hint_unlocks') AS tbl").fetchone()
            if not hint_exists or hint_exists["tbl"] is None:
                raw_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS hint_unlocks (
                        id BIGSERIAL PRIMARY KEY,
                        team_id BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
                        challenge_id BIGINT NOT NULL REFERENCES challenges(id) ON DELETE CASCADE,
                        hint_index INTEGER NOT NULL,
                        user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        cost_points INTEGER NOT NULL DEFAULT 30,
                        unlocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        UNIQUE (team_id, challenge_id, hint_index)
                    )
                    """
                )
            raw_conn.execute("ALTER TABLE hint_unlocks ENABLE ROW LEVEL SECURITY")
            raw_conn.execute("DELETE FROM score_events WHERE reason LIKE 'hint_unlock:%'")
            raw_conn.execute(
                "DELETE FROM score_events WHERE reason = 'challenge_solve' AND challenge_id IS NULL"
            )
            raw_conn.commit()
        return

    migration_file = BASE_DIR / "migrations" / "001_initial_sqlite.sql"
    sql = migration_file.read_text(encoding="utf-8")
    conn = get_connection(db_path)
    try:
        conn.executescript(sql)
        conn.execute("DELETE FROM score_events WHERE reason = 'challenge_solve' AND challenge_id IS NULL")
        conn.commit()
    finally:
        conn.close()
