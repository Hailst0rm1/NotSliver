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
    ip_addresses    TEXT,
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
    ip_addresses    TEXT,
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

CREATE TABLE IF NOT EXISTS engagements (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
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
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    engagement_id   TEXT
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
    operation_id    TEXT,
    session_id      TEXT,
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
    engagement_id   TEXT,
    report_path     TEXT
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

CREATE TABLE IF NOT EXISTS engagement_variables (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    name            TEXT NOT NULL,
    value           TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(engagement_id, name)
);

CREATE TABLE IF NOT EXISTS engagement_credentials (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    set_name        TEXT NOT NULL,
    domain          TEXT NOT NULL DEFAULT '',
    username        TEXT NOT NULL DEFAULT '',
    password        TEXT NOT NULL DEFAULT '',
    nt_hash         TEXT NOT NULL DEFAULT '',
    aes_key         TEXT NOT NULL DEFAULT '',
    krb5ccname      TEXT NOT NULL DEFAULT '',
    target          TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS engagement_hostnames (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    ip_address      TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    source          TEXT NOT NULL DEFAULT 'manual',
    info            TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(engagement_id, hostname)
);

CREATE TABLE IF NOT EXISTS enumeration_scans (
    id              TEXT PRIMARY KEY,
    engagement_id   TEXT NOT NULL,
    operation_id    TEXT NOT NULL,
    scan_type       TEXT NOT NULL,
    output_dir      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    parameters      TEXT,
    pid             INTEGER,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS starred_files (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    file_path       TEXT NOT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(scan_id, file_path)
);

CREATE INDEX IF NOT EXISTS idx_operations_session ON operations(session_id);
CREATE INDEX IF NOT EXISTS idx_engagement_variables_eid ON engagement_variables(engagement_id);
CREATE INDEX IF NOT EXISTS idx_engagement_credentials_eid ON engagement_credentials(engagement_id);
CREATE INDEX IF NOT EXISTS idx_engagement_hostnames_eid ON engagement_hostnames(engagement_id);
CREATE INDEX IF NOT EXISTS idx_enumeration_scans_eid ON enumeration_scans(engagement_id);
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
        ("operations", "engagement_id", "ALTER TABLE operations ADD COLUMN engagement_id TEXT"),
        ("loot", "engagement_id", "ALTER TABLE loot ADD COLUMN engagement_id TEXT"),
        ("loot", "report_path", "ALTER TABLE loot ADD COLUMN report_path TEXT"),
        ("loot", "source", "ALTER TABLE loot ADD COLUMN source TEXT NOT NULL DEFAULT 'local'"),
        ("loot", "server_loot_id", "ALTER TABLE loot ADD COLUMN server_loot_id TEXT"),
        ("loot", "starred", "ALTER TABLE loot ADD COLUMN starred INTEGER NOT NULL DEFAULT 0"),
        ("engagement_credentials", "krb5ccname", "ALTER TABLE engagement_credentials ADD COLUMN krb5ccname TEXT NOT NULL DEFAULT ''"),
        ("engagement_credentials", "domain", "ALTER TABLE engagement_credentials ADD COLUMN domain TEXT NOT NULL DEFAULT ''"),
        ("sessions", "ip_addresses", "ALTER TABLE sessions ADD COLUMN ip_addresses TEXT"),
        ("beacons", "ip_addresses", "ALTER TABLE beacons ADD COLUMN ip_addresses TEXT"),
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

    # Rebuild engagement_hostnames with UNIQUE(engagement_id, hostname) instead of
    # UNIQUE(engagement_id, ip_address, hostname) so one hostname can only map to one IP.
    try:
        idx = _db.execute("PRAGMA index_info('sqlite_autoindex_engagement_hostnames_1')").fetchall()
        col_names = [row[2] for row in idx]
        if "ip_address" in col_names:
            _db.executescript("""
                CREATE TABLE IF NOT EXISTS engagement_hostnames_new (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id   TEXT NOT NULL,
                    ip_address      TEXT NOT NULL,
                    hostname        TEXT NOT NULL,
                    source          TEXT NOT NULL DEFAULT 'manual',
                    info            TEXT NOT NULL DEFAULT '',
                    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(engagement_id, hostname)
                );
                INSERT OR REPLACE INTO engagement_hostnames_new
                    (engagement_id, ip_address, hostname, source, info, created_at)
                    SELECT engagement_id, ip_address, hostname, source, info, created_at
                    FROM engagement_hostnames ORDER BY id ASC;
                DROP TABLE engagement_hostnames;
                ALTER TABLE engagement_hostnames_new RENAME TO engagement_hostnames;
                CREATE INDEX IF NOT EXISTS idx_engagement_hostnames_eid
                    ON engagement_hostnames(engagement_id);
            """)
            _db.commit()
            logger.info("Migration: rebuilt engagement_hostnames with UNIQUE(engagement_id, hostname)")
    except Exception as e:
        logger.debug(f"Migration skipped (engagement_hostnames unique constraint): {e}")

    # Remove UNIQUE(engagement_id, set_name) from engagement_credentials
    # since set_name (description) is now optional and duplicates are valid.
    try:
        # Check if table has a unique constraint on set_name by looking at the CREATE TABLE sql
        tbl_sql = _db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='engagement_credentials'"
        ).fetchone()
        needs_rebuild = tbl_sql and "UNIQUE" in (tbl_sql[0] or "")
        if needs_rebuild:
            _db.executescript("""
                CREATE TABLE IF NOT EXISTS engagement_credentials_new (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id   TEXT NOT NULL,
                    set_name        TEXT NOT NULL DEFAULT '',
                    domain          TEXT NOT NULL DEFAULT '',
                    username        TEXT NOT NULL DEFAULT '',
                    password        TEXT NOT NULL DEFAULT '',
                    nt_hash         TEXT NOT NULL DEFAULT '',
                    aes_key         TEXT NOT NULL DEFAULT '',
                    krb5ccname      TEXT NOT NULL DEFAULT '',
                    target          TEXT NOT NULL DEFAULT '',
                    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO engagement_credentials_new
                    (id, engagement_id, set_name, domain, username, password, nt_hash, aes_key, krb5ccname, target, created_at)
                    SELECT id, engagement_id, set_name,
                           COALESCE(domain, ''), username, password, nt_hash, aes_key,
                           COALESCE(krb5ccname, ''), target, created_at
                    FROM engagement_credentials;
                DROP TABLE engagement_credentials;
                ALTER TABLE engagement_credentials_new RENAME TO engagement_credentials;
                CREATE INDEX IF NOT EXISTS idx_engagement_credentials_eid
                    ON engagement_credentials(engagement_id);
            """)
            _db.commit()
            logger.info("Migration: removed UNIQUE constraint from engagement_credentials")
    except Exception as e:
        logger.debug(f"Migration skipped (engagement_credentials unique constraint): {e}")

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

    # Migrate loot table: drop FK constraint and NOT NULL on operation_id/session_id
    # so that server-synced loot (which has no operation) can be inserted.
    try:
        fk_info = _db.execute("PRAGMA foreign_key_list(loot)").fetchall()
        if fk_info:
            _db.execute("PRAGMA foreign_keys=OFF")
            _db.executescript("""
                CREATE TABLE IF NOT EXISTS loot_new (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id    TEXT,
                    session_id      TEXT,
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
                    engagement_id   TEXT,
                    report_path     TEXT,
                    source          TEXT NOT NULL DEFAULT 'local',
                    server_loot_id  TEXT
                );
                INSERT OR IGNORE INTO loot_new
                    SELECT id, operation_id, session_id, action_id, loot_type, name,
                           description, file_path, content, remote_path, size_bytes,
                           hostname, collected_at, engagement_id, report_path,
                           COALESCE(source, 'local'), server_loot_id
                    FROM loot;
                DROP TABLE loot;
                ALTER TABLE loot_new RENAME TO loot;
            """)
            _db.execute("PRAGMA foreign_keys=ON")
            _db.commit()
            logger.info("Migration: rebuilt loot table (removed FK constraint, nullable operation_id/session_id)")
    except Exception as e:
        logger.debug(f"Migration skipped (loot table rebuild): {e}")
        # Re-enable FK in case of failure
        try:
            _db.execute("PRAGMA foreign_keys=ON")
        except Exception:
            pass

    # Ensure indexes exist on migrated databases
    for idx_sql in (
        "CREATE INDEX IF NOT EXISTS idx_operations_engagement ON operations(engagement_id)",
        "CREATE INDEX IF NOT EXISTS idx_loot_engagement ON loot(engagement_id)",
        "CREATE INDEX IF NOT EXISTS idx_loot_server_loot_id ON loot(server_loot_id)",
    ):
        try:
            _db.execute(idx_sql)
            _db.commit()
        except Exception:
            pass


def get_db() -> sqlite3.Connection:
    if _db is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _db


def execute_write(query: str, params: tuple = ()) -> None:
    with _lock:
        _db.execute(query, params)
        _db.commit()


def execute_write_returning(query: str, params: tuple = ()) -> int:
    """Execute an INSERT and return the lastrowid."""
    with _lock:
        cursor = _db.execute(query, params)
        _db.commit()
        return cursor.lastrowid


def execute_write_many(queries: list[tuple[str, tuple]]) -> None:
    with _lock:
        for query, params in queries:
            _db.execute(query, params)
        _db.commit()


# --- Engagement helpers ---

def get_active_engagement_id() -> str | None:
    """Read the active engagement ID from the config table."""
    try:
        row = _db.execute("SELECT value FROM config WHERE key='active_engagement_id'").fetchone()
        return row["value"] if row else None
    except Exception:
        return None


def set_active_engagement(engagement_id: str | None) -> None:
    """Set or clear the active engagement."""
    if engagement_id:
        execute_write(
            "INSERT OR REPLACE INTO config (key, value) VALUES ('active_engagement_id', ?)",
            (engagement_id,),
        )
    else:
        execute_write("DELETE FROM config WHERE key='active_engagement_id'")


def get_engagement(engagement_id: str) -> dict | None:
    """Fetch a single engagement by ID."""
    row = _db.execute("SELECT * FROM engagements WHERE id = ?", (engagement_id,)).fetchone()
    return dict(row) if row else None


def get_all_engagements() -> list[dict]:
    """Fetch all engagements ordered by creation date (newest first)."""
    rows = _db.execute("SELECT * FROM engagements ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def get_active_engagement() -> dict | None:
    """Return the full engagement dict for the active engagement, or None."""
    eid = get_active_engagement_id()
    if not eid:
        return None
    return get_engagement(eid)


def get_engagement_variables(engagement_id: str) -> dict:
    """Return {name: value} dict for an engagement's variables."""
    rows = _db.execute(
        "SELECT name, value FROM engagement_variables WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    return {row["name"]: row["value"] for row in rows}


def get_username_map() -> dict:
    """Load resolved usernames from DB for sessions and beacons.

    Returns {target_id: username} for targets where enrichment resolved
    the username (used as fallback when Sliver reports '<err>').
    """
    username_map = {}
    try:
        db = get_db()
        for row in db.execute(
            "SELECT id, username FROM sessions WHERE username IS NOT NULL AND username != '' AND username != '<err>'"
        ).fetchall():
            username_map[row["id"]] = row["username"]
        for row in db.execute(
            "SELECT id, username FROM beacons WHERE username IS NOT NULL AND username != '' AND username != '<err>'"
        ).fetchall():
            username_map[row["id"]] = row["username"]
    except Exception:
        pass
    return username_map


def set_engagement_variable(engagement_id: str, name: str, value: str) -> None:
    """Set a single engagement variable."""
    execute_write(
        "INSERT OR REPLACE INTO engagement_variables (engagement_id, name, value, updated_at) "
        "VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
        (engagement_id, name, value),
    )
