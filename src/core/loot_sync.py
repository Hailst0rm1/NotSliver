"""Background loot sync: pulls new loot from Sliver server into local DB."""

import logging
import threading
from pathlib import Path
from typing import Optional

from .async_bridge import submit_async_wait
from . import sliver_client
from .database import get_db, execute_write
from .config import LOOT_DIR

logger = logging.getLogger(__name__)

_sync_thread: Optional[threading.Thread] = None
_stop_event = threading.Event()

SYNC_INTERVAL = 30  # seconds
MAX_ITEMS_PER_TICK = 20  # cap downloads per sync cycle


def start_loot_sync():
    """Start the background loot sync daemon thread."""
    global _sync_thread
    if _sync_thread is not None and _sync_thread.is_alive():
        return
    _stop_event.clear()
    _sync_thread = threading.Thread(target=_sync_loop, daemon=True, name="loot-sync")
    _sync_thread.start()
    logger.info("Loot sync thread started (interval=%ds)", SYNC_INTERVAL)


def stop_loot_sync():
    """Signal the sync thread to stop."""
    _stop_event.set()


def _sync_loop():
    """Main sync loop — runs until _stop_event is set."""
    # Run first sync immediately on start
    try:
        _sync_once()
    except Exception as e:
        logger.warning("Loot sync initial tick failed: %s", e)

    while not _stop_event.is_set():
        _stop_event.wait(SYNC_INTERVAL)
        if _stop_event.is_set():
            break
        try:
            _sync_once()
        except Exception as e:
            logger.warning("Loot sync tick failed: %s", e)


def _sync_once():
    """Single sync tick: list server loot, diff, download new items."""
    # Check connection
    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
    except Exception as e:
        logger.debug("Loot sync: connection check failed: %s", e)
        return
    if not connected:
        logger.debug("Loot sync: not connected, skipping")
        return

    # Fetch server loot list (metadata only, content=None)
    try:
        server_items = submit_async_wait(sliver_client.server_loot_list(), timeout=15)
    except Exception as e:
        logger.warning("Loot sync: failed to list server loot: %s", e)
        return

    if not server_items:
        logger.debug("Loot sync: no items on server")
        return

    logger.info("Loot sync: found %d item(s) on server", len(server_items))

    # Get set of server_loot_ids already known locally
    db = get_db()
    known_rows = db.execute(
        "SELECT server_loot_id FROM loot WHERE server_loot_id IS NOT NULL"
    ).fetchall()
    known_ids = {row["server_loot_id"] for row in known_rows}

    new_count = 0
    for item in server_items:
        if new_count >= MAX_ITEMS_PER_TICK:
            break

        server_id = item.get("loot_id", "")
        if not server_id:
            continue
        if server_id in known_ids:
            continue  # Already imported or pushed by us

        # Download content
        try:
            full_item = submit_async_wait(
                sliver_client.server_loot_content(server_id), timeout=15
            )
        except Exception as e:
            logger.warning("Loot sync: failed to fetch content for %s: %s", server_id, e)
            continue

        if not full_item:
            logger.debug("Loot sync: empty content for %s", server_id)
            continue

        # Save file to disk
        file_path = None
        content_text = full_item.get("content")
        data = full_item.get("data", b"")
        if data:
            file_path = _save_server_loot_file(server_id, item.get("name", "loot"), data)

        # Insert into local DB
        execute_write(
            """INSERT INTO loot
               (operation_id, session_id, action_id, loot_type, name,
                description, file_path, content, remote_path, size_bytes,
                hostname, collected_at, source, server_loot_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'server', ?)""",
            (
                None,                            # operation_id (none for server loot)
                None,                            # session_id
                None,                            # action_id
                item.get("loot_type", "file"),
                item.get("name", ""),
                None,                            # description
                file_path,
                content_text,
                None,                            # remote_path
                item.get("size_bytes", 0),
                item.get("hostname", ""),
                item.get("collected_at", ""),
                server_id,
            ),
        )
        logger.info("Loot sync: imported '%s' (server_id=%s)", item.get("name", ""), server_id[:8])
        known_ids.add(server_id)  # Prevent re-processing in this tick
        new_count += 1

    if new_count:
        logger.info("Loot sync: imported %d new item(s) from server", new_count)
    else:
        logger.debug("Loot sync: all %d server items already known locally", len(server_items))


def _save_server_loot_file(server_id: str, name: str, data: bytes) -> str:
    """Save server loot content to disk. Returns file path."""
    loot_dir = LOOT_DIR / "server" / server_id[:8]
    loot_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in ".-_" else "_" for c in name)
    if not safe_name:
        safe_name = "loot"
    file_path = loot_dir / safe_name
    file_path.write_bytes(data)
    return str(file_path)
