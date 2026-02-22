"""
SQLite database management.

Uses standard sqlite3 with check_same_thread=False since both Flask
(main thread) and async operations (background thread) access the DB.
A threading lock protects write operations.
"""

import sqlite3
import threading
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_db: Optional[sqlite3.Connection] = None
_lock = threading.Lock()

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS config (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
    id              TEXT PRIMARY KEY,
    name            TEXT,
    remote_address  TEXT,
    hostname        TEXT,
    username        TEXT,
    os              TEXT,
    arch            TEXT,
    transport       TEXT,
    pid             INTEGER,
    filename        TEXT,
    active_c2       TEXT,
    priv_level      TEXT,
    process_integrity TEXT,
    process_name    TEXT,
    first_seen      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_alive        BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS beacons (
    id              TEXT PRIMARY KEY,
    name            TEXT,
    remote_address  TEXT,
    hostname        TEXT,
    username        TEXT,
    os              TEXT,
    arch            TEXT,
    transport       TEXT,
    interval_secs   INTEGER,
    jitter          INTEGER,
    next_checkin    TIMESTAMP,
    priv_level      TEXT,
    process_integrity TEXT,
    process_name    TEXT,
    first_seen      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_alive        BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS listeners (
    id          INTEGER PRIMARY KEY,
    type        TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    domain      TEXT,
    started_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_active   BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS operations (
    id              TEXT PRIMARY KEY,
    type            TEXT NOT NULL,
    session_id      TEXT,
    status          TEXT NOT NULL DEFAULT 'pending',
    parameters      TEXT,
    started_at      TIMESTAMP,
    completed_at    TIMESTAMP,
    error_message   TEXT,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS operation_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id    TEXT NOT NULL,
    action_id       TEXT,
    level           TEXT NOT NULL DEFAULT 'info',
    message         TEXT NOT NULL,
    timestamp       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (operation_id) REFERENCES operations(id)
);

CREATE TABLE IF NOT EXISTS loot (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id    TEXT NOT NULL,
    session_id      TEXT NOT NULL,
    action_id       TEXT,
    loot_type       TEXT NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT,
    file_path       TEXT,
    content         TEXT,
    remote_path     TEXT,
    size_bytes      INTEGER,
    hostname        TEXT,
    collected_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (operation_id) REFERENCES operations(id)
);

CREATE TABLE IF NOT EXISTS action_templates (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    group_name      TEXT NOT NULL,
    platform        TEXT NOT NULL DEFAULT 'windows',
    description     TEXT,
    command_type    TEXT NOT NULL,
    command         TEXT NOT NULL,
    arguments       TEXT,
    requires_admin  BOOLEAN DEFAULT 0,
    parameters      TEXT,
    sort_order      INTEGER DEFAULT 100,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_builtin      BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS armory_packages (
    name            TEXT PRIMARY KEY,
    version         TEXT,
    description     TEXT,
    type            TEXT,
    is_installed    BOOLEAN DEFAULT 0,
    installed_at    TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scripts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    local_path      TEXT,
    description     TEXT,
    source_url      TEXT,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS server_loot_seen (
    loot_id     TEXT PRIMARY KEY,
    first_seen  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_operations_session ON operations(session_id);
CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status);
CREATE INDEX IF NOT EXISTS idx_operations_type ON operations(type);
CREATE INDEX IF NOT EXISTS idx_loot_session ON loot(session_id);
CREATE INDEX IF NOT EXISTS idx_loot_operation ON loot(operation_id);
CREATE INDEX IF NOT EXISTS idx_operation_logs_operation ON operation_logs(operation_id);
"""


def init_db(db_path: str) -> None:
    global _db
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    _db = sqlite3.connect(db_path, check_same_thread=False)
    _db.row_factory = sqlite3.Row
    _db.execute("PRAGMA journal_mode=WAL")
    _db.execute("PRAGMA foreign_keys=ON")
    with _lock:
        _db.executescript(SCHEMA_SQL)
        # Migrations for existing databases
        _run_migrations()
    logger.info(f"Database initialized at {db_path}")


def _run_migrations() -> None:
    """Apply schema migrations for existing databases."""
    migrations = [
        ("beacons", "priv_level", "ALTER TABLE beacons ADD COLUMN priv_level TEXT"),
        ("listeners", "profile", "ALTER TABLE listeners ADD COLUMN profile TEXT"),
        ("operation_logs", "action_id", "ALTER TABLE operation_logs ADD COLUMN action_id TEXT"),
        ("loot", "action_id", "ALTER TABLE loot ADD COLUMN action_id TEXT"),
        ("loot", "hostname", "ALTER TABLE loot ADD COLUMN hostname TEXT"),
        ("action_templates", "sort_order", "ALTER TABLE action_templates ADD COLUMN sort_order INTEGER DEFAULT 100"),
        ("sessions", "process_integrity", "ALTER TABLE sessions ADD COLUMN process_integrity TEXT"),
        ("beacons", "process_integrity", "ALTER TABLE beacons ADD COLUMN process_integrity TEXT"),
        ("sessions", "process_name", "ALTER TABLE sessions ADD COLUMN process_name TEXT"),
        ("beacons", "process_name", "ALTER TABLE beacons ADD COLUMN process_name TEXT"),
    ]
    for table, column, sql in migrations:
        try:
            cols = [row[1] for row in _db.execute(f"PRAGMA table_info({table})").fetchall()]
            if column not in cols:
                _db.execute(sql)
                _db.commit()
                logger.info(f"Migration: added {column} to {table}")
        except Exception as e:
            logger.debug(f"Migration skipped ({table}.{column}): {e}")

    # Backfill hostname on loot rows that predate the hostname column
    try:
        _db.execute("""
            UPDATE loot SET hostname = COALESCE(
                (SELECT hostname FROM sessions WHERE id = loot.session_id AND hostname IS NOT NULL),
                (SELECT hostname FROM beacons WHERE id = loot.session_id AND hostname IS NOT NULL)
            )
            WHERE hostname IS NULL AND session_id != ''
        """)
        _db.commit()
    except Exception as e:
        logger.debug(f"Migration skipped (loot hostname backfill): {e}")

    # Migrate scripts table: drop removed columns (filename, used_by)
    try:
        cols = [row[1] for row in _db.execute("PRAGMA table_info(scripts)").fetchall()]
        if "filename" in cols or "used_by" in cols:
            _db.executescript("""
                CREATE TABLE IF NOT EXISTS scripts_new (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    name            TEXT NOT NULL UNIQUE,
                    local_path      TEXT,
                    description     TEXT,
                    source_url      TEXT,
                    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                INSERT OR IGNORE INTO scripts_new (id, name, local_path, description, source_url, created_at)
                    SELECT id, name, local_path, description, source_url, created_at FROM scripts;
                DROP TABLE scripts;
                ALTER TABLE scripts_new RENAME TO scripts;
            """)
            logger.info("Migration: rebuilt scripts table (removed filename/used_by columns)")
    except Exception as e:
        logger.debug(f"Migration skipped (scripts table rebuild): {e}")


def get_db() -> sqlite3.Connection:
    if _db is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _db


def execute_write(query: str, params: tuple = ()) -> None:
    with _lock:
        _db.execute(query, params)
        _db.commit()


def execute_write_many(queries: list[tuple[str, tuple]]) -> None:
    with _lock:
        for query, params in queries:
            _db.execute(query, params)
        _db.commit()
