"""Dashboard route: unified overview with sessions, beacons, and operations."""

import json
import logging
from flask import Blueprint, render_template

from ...core.async_bridge import submit_async_wait, submit_async
from ...core import sliver_client, task_manager
from ...core.database import get_db, execute_write

logger = logging.getLogger(__name__)

bp = Blueprint("dashboard", __name__)

# Track which targets we've already kicked off enrichment for
# so we don't spam whoami on every dashboard refresh
_enrichment_pending = set()


def _get_priv_map():
    """Load privilege levels from DB for sessions and beacons."""
    priv_map = {}
    try:
        db = get_db()
        for row in db.execute("SELECT id, priv_level FROM sessions WHERE priv_level IS NOT NULL").fetchall():
            priv_map[row["id"]] = row["priv_level"]
        for row in db.execute("SELECT id, priv_level FROM beacons WHERE priv_level IS NOT NULL").fetchall():
            priv_map[row["id"]] = row["priv_level"]
    except Exception:
        pass
    return priv_map


async def _enrich_target(target_id, target_type, table):
    """Background task: detect privilege level and store in DB."""
    try:
        priv_level = await sliver_client.detect_privilege_level(target_id, target_type)
        execute_write(
            f"INSERT INTO {table} (id, priv_level) VALUES (?, ?) "
            f"ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level",
            (target_id, priv_level),
        )
        logger.info(f"Auto-enriched {target_type} {target_id[:8]}: {priv_level}")
    except Exception as e:
        logger.debug(f"Auto-enrich failed for {target_type} {target_id[:8]}: {e}")
    finally:
        _enrichment_pending.discard(target_id)


def _trigger_auto_enrichment(sessions, beacons, priv_map):
    """Fire off background privilege detection for un-enriched Windows targets."""
    for s in sessions:
        if s.ID not in priv_map and s.ID not in _enrichment_pending:
            if hasattr(s, "OS") and s.OS and s.OS.lower() == "windows":
                if not getattr(s, "IsDead", False):
                    _enrichment_pending.add(s.ID)
                    submit_async(_enrich_target(s.ID, "session", "sessions"))

    for b in beacons:
        if b.ID not in priv_map and b.ID not in _enrichment_pending:
            if hasattr(b, "OS") and b.OS and b.OS.lower() == "windows":
                if not getattr(b, "IsDead", False):
                    _enrichment_pending.add(b.ID)
                    submit_async(_enrich_target(b.ID, "beacon", "beacons"))


def _enrich_ops(ops, sessions, beacons):
    """Add hostname and action_names to operation dicts for dashboard display."""
    # Build hostname lookup from live session/beacon data
    hostname_map = {}
    for s in sessions:
        hostname_map[s.ID] = s.Hostname
    for b in beacons:
        hostname_map[b.ID] = b.Hostname

    # Build action name lookup from DB
    action_name_map = {}
    try:
        db = get_db()
        for row in db.execute("SELECT id, name FROM action_templates").fetchall():
            action_name_map[row["id"]] = row["name"]
    except Exception:
        pass

    for op in ops:
        # Hostname from live data
        target_id = op.get("session_id", "")
        op["hostname"] = hostname_map.get(target_id, "")

        # Action names from parameters JSON
        action_names = []
        try:
            params = json.loads(op.get("parameters", "{}") or "{}")
            for aid in params.get("action_ids", []):
                name = action_name_map.get(aid, aid)
                action_names.append(name)
        except (json.JSONDecodeError, TypeError):
            pass
        op["action_names"] = action_names

    return ops


@bp.route("/")
def index():
    connected = False
    sessions = []
    beacons = []
    version = None

    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
        if connected:
            sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
            beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
            version = submit_async_wait(sliver_client.get_version(), timeout=5)
    except Exception:
        pass

    recent_ops = task_manager.get_recent_operations(limit=10)
    recent_ops = _enrich_ops(recent_ops, sessions, beacons)
    priv_map = _get_priv_map()

    # Auto-enrich any Windows targets missing privilege info
    if connected:
        _trigger_auto_enrichment(sessions, beacons, priv_map)

    return render_template(
        "dashboard.html",
        connected=connected,
        sessions=sessions,
        beacons=beacons,
        session_count=len(sessions),
        beacon_count=len(beacons),
        version=version,
        recent_ops=recent_ops,
        priv_map=priv_map,
    )
