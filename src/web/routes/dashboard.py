"""Dashboard route: unified overview with sessions, beacons, and operations."""

import json
import logging
from flask import Blueprint, render_template, request, redirect, url_for, flash

from ...core.async_bridge import submit_async_wait, submit_async
from ...core import sliver_client, task_manager
from ...core.database import get_db, execute_write, get_username_map

logger = logging.getLogger(__name__)

bp = Blueprint("dashboard", __name__)

# Track which targets we've already kicked off enrichment for
# so we don't spam whoami on every dashboard refresh
_enrichment_pending = set()

# Track which sessions we've already attempted auto-migration for
_migration_attempted = set()

# Auto-migrate target process by integrity level
_MIGRATE_TARGETS = {
    "medium": "explorer.exe",
    "high": "lsass.exe",
}


def _is_auto_migrate_enabled():
    """Check if auto-migrate is enabled in config (default: true)."""
    try:
        db = get_db()
        row = db.execute("SELECT value FROM config WHERE key='auto_migrate'").fetchone()
        if row is None:
            return True  # Default enabled
        return row["value"].lower() in ("true", "1", "yes")
    except Exception:
        return True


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


def _get_process_map():
    """Load process integrity and name from DB for sessions and beacons.

    Returns a dict of {target_id: (integrity, process_name)}.
    """
    process_map = {}
    try:
        db = get_db()
        for row in db.execute(
            "SELECT id, process_integrity, process_name FROM sessions "
            "WHERE process_integrity IS NOT NULL OR process_name IS NOT NULL"
        ).fetchall():
            process_map[row["id"]] = (row["process_integrity"] or "", row["process_name"] or "")
        for row in db.execute(
            "SELECT id, process_integrity, process_name FROM beacons "
            "WHERE process_integrity IS NOT NULL OR process_name IS NOT NULL"
        ).fetchall():
            process_map[row["id"]] = (row["process_integrity"] or "", row["process_name"] or "")
    except Exception:
        pass
    return process_map


def _get_ip_map():
    """Load IP addresses from DB for sessions and beacons.

    Returns a dict of {target_id: list[str]}.
    """
    ip_map = {}
    try:
        db = get_db()
        for row in db.execute("SELECT id, ip_addresses FROM sessions WHERE ip_addresses IS NOT NULL").fetchall():
            ip_map[row["id"]] = row["ip_addresses"].split("\n")
        for row in db.execute("SELECT id, ip_addresses FROM beacons WHERE ip_addresses IS NOT NULL").fetchall():
            ip_map[row["id"]] = row["ip_addresses"].split("\n")
    except Exception:
        pass
    return ip_map


def _normalize_integrity(raw: str) -> str:
    """Normalize Windows integrity level strings to simple keys.

    Sliver GetPrivs may return values like 'Medium Mandatory Level',
    'High Mandatory Level', etc.  Normalize to 'medium', 'high', etc.
    """
    lower = raw.strip().lower()
    for level in ("untrusted", "low", "medium", "high", "system"):
        if level in lower:
            return level
    return lower


async def _enrich_target(target_id, target_type, table, skip_windows=False):
    """Background task: detect privilege level, process integrity and name, store in DB.

    Also triggers auto-migration if enabled and integrity level matches.
    Skips migration if the target is already running in the migrate target process.
    When skip_windows=True, only runs ifconfig (for non-Windows targets).
    """
    try:
        priv_level = ""
        whoami_output = ""
        process_integrity = ""
        process_name = ""
        resolved_username = ""

        if not skip_windows:
            priv_level, whoami_output = await sliver_client.detect_privilege_level(target_id, target_type)
            process_integrity, process_name = await sliver_client.get_process_info(target_id, target_type)
            resolved_username = sliver_client.parse_username_from_whoami(whoami_output)

        # Get network interfaces (works on all platforms)
        ip_list = await sliver_client.get_ifconfig(target_id, target_type)
        ip_addresses = "\n".join(ip_list) if ip_list else None

        if skip_windows:
            # Only update IP addresses for non-Windows targets
            execute_write(
                f"INSERT INTO {table} (id, ip_addresses) VALUES (?, ?) "
                f"ON CONFLICT(id) DO UPDATE SET ip_addresses = COALESCE(excluded.ip_addresses, {table}.ip_addresses)",
                (target_id, ip_addresses),
            )
        elif resolved_username:
            execute_write(
                f"INSERT INTO {table} (id, priv_level, process_integrity, process_name, username, ip_addresses) VALUES (?, ?, ?, ?, ?, ?) "
                f"ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level, "
                f"process_integrity = excluded.process_integrity, process_name = excluded.process_name, "
                f"username = COALESCE(NULLIF(excluded.username, ''), {table}.username), "
                f"ip_addresses = COALESCE(excluded.ip_addresses, {table}.ip_addresses)",
                (target_id, priv_level, process_integrity, process_name, resolved_username, ip_addresses),
            )
        else:
            execute_write(
                f"INSERT INTO {table} (id, priv_level, process_integrity, process_name, ip_addresses) VALUES (?, ?, ?, ?, ?) "
                f"ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level, "
                f"process_integrity = excluded.process_integrity, process_name = excluded.process_name, "
                f"ip_addresses = COALESCE(excluded.ip_addresses, {table}.ip_addresses)",
                (target_id, priv_level, process_integrity, process_name, ip_addresses),
            )
        logger.info(f"Auto-enriched {target_type} {target_id[:8]}: priv={priv_level}, integrity='{process_integrity}', process={process_name}, resolved_user='{resolved_username}', ips={ip_list}")

        # Auto-migrate based on integrity level (sessions and beacons)
        if not skip_windows and target_id not in _migration_attempted:
            _migration_attempted.add(target_id)
            auto_migrate = _is_auto_migrate_enabled()
            integrity_key = _normalize_integrity(process_integrity) if process_integrity else ""
            migrate_target = _MIGRATE_TARGETS.get(integrity_key) if integrity_key else None
            # Check if already running in the target process
            already_in_target = (
                migrate_target
                and process_name
                and process_name.lower() == migrate_target.lower()
            )
            logger.info(
                f"Auto-migrate check {target_id[:8]}: enabled={auto_migrate}, "
                f"type={target_type}, raw_integrity='{process_integrity}', "
                f"normalized='{integrity_key}', process='{process_name}', "
                f"migrate_target={migrate_target}, already_in_target={already_in_target}"
            )
            if auto_migrate and migrate_target and already_in_target:
                logger.info(f"Auto-migrate skipped {target_id[:8]}: already in {process_name}")
            elif auto_migrate and migrate_target:
                try:
                    await sliver_client.migrate_target(target_id, target_type, migrate_target)
                    logger.info(f"Auto-migrated {target_type} {target_id[:8]} to {migrate_target} (integrity={integrity_key})")
                except Exception as me:
                    logger.warning(f"Auto-migrate failed for {target_type} {target_id[:8]} to {migrate_target}: {me}")
            elif auto_migrate and process_integrity and not migrate_target:
                logger.info(f"Auto-migrate skipped {target_id[:8]}: integrity '{integrity_key}' has no migrate target")
    except Exception as e:
        logger.warning(f"Auto-enrich failed for {target_type} {target_id[:8]}: {e}")
    finally:
        _enrichment_pending.discard(target_id)


def _needs_enrichment(target_id, priv_map, process_map, username_map, username_from_proto):
    """Check whether a target still needs enrichment.

    Re-enrich if any of: priv_level missing, process info missing,
    or username is '<err>' and we don't have a resolved one yet.
    """
    if target_id not in priv_map:
        return True
    pinfo = process_map.get(target_id, ("", ""))
    if not pinfo[0] and not pinfo[1]:
        return True
    if username_from_proto in ("", "<err>") and target_id not in username_map:
        return True
    return False


def _trigger_auto_enrichment(sessions, beacons, priv_map, process_map=None, username_map=None, ip_map=None):
    """Fire off background privilege detection for un-enriched Windows targets and ifconfig for all."""
    if process_map is None:
        process_map = {}
    if username_map is None:
        username_map = {}
    if ip_map is None:
        ip_map = {}

    for s in sessions:
        if s.ID not in _enrichment_pending:
            is_dead = getattr(s, "IsDead", False)
            is_windows = hasattr(s, "OS") and s.OS and s.OS.lower() == "windows"
            needs_ips = s.ID not in ip_map
            needs_win = is_windows and _needs_enrichment(s.ID, priv_map, process_map, username_map, getattr(s, "Username", ""))
            if not is_dead and (needs_win or needs_ips):
                _enrichment_pending.add(s.ID)
                submit_async(_enrich_target(s.ID, "session", "sessions", skip_windows=(not needs_win)))

    for b in beacons:
        if b.ID not in _enrichment_pending:
            is_dead = getattr(b, "IsDead", False)
            is_windows = hasattr(b, "OS") and b.OS and b.OS.lower() == "windows"
            needs_ips = b.ID not in ip_map
            needs_win = is_windows and _needs_enrichment(b.ID, priv_map, process_map, username_map, getattr(b, "Username", ""))
            if not is_dead and (needs_win or needs_ips):
                _enrichment_pending.add(b.ID)
                submit_async(_enrich_target(b.ID, "beacon", "beacons", skip_windows=(not needs_win)))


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
    process_map = _get_process_map()
    username_map = get_username_map()
    ip_map = _get_ip_map()

    # Auto-enrich any targets missing privilege info or IPs
    if connected:
        _trigger_auto_enrichment(sessions, beacons, priv_map, process_map, username_map, ip_map)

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
        process_map=process_map,
        username_map=username_map,
        ip_map=ip_map,
    )


@bp.route("/kill-sessions", methods=["POST"])
def kill_sessions():
    """Kill selected sessions (or all if kill_all is set)."""
    kill_all = request.form.get("kill_all") == "1"
    ids = request.form.getlist("session_ids")

    if kill_all:
        try:
            sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
            ids = [s.ID for s in sessions]
        except Exception as e:
            flash(f"Failed to list sessions: {e}", "error")
            return redirect(url_for("dashboard.index"))

    if not ids:
        flash("No sessions selected", "error")
        return redirect(url_for("dashboard.index"))

    killed = 0
    failed = 0
    for sid in ids:
        try:
            result = submit_async_wait(sliver_client.kill_session(sid), timeout=10)
            if result:
                killed += 1
            else:
                failed += 1
        except Exception:
            failed += 1

    msg = f"Killed {killed} session(s)"
    if failed:
        msg += f", {failed} failed"
    flash(msg, "success" if not failed else "warning")
    return redirect(url_for("dashboard.index"))


@bp.route("/kill-beacons", methods=["POST"])
def kill_beacons():
    """Kill selected beacons (or all if kill_all is set)."""
    kill_all = request.form.get("kill_all") == "1"
    ids = request.form.getlist("beacon_ids")

    if kill_all:
        try:
            beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
            ids = [b.ID for b in beacons]
        except Exception as e:
            flash(f"Failed to list beacons: {e}", "error")
            return redirect(url_for("dashboard.index"))

    if not ids:
        flash("No beacons selected", "error")
        return redirect(url_for("dashboard.index"))

    killed = 0
    failed = 0
    for bid in ids:
        try:
            result = submit_async_wait(sliver_client.kill_beacon(bid), timeout=10)
            if result:
                killed += 1
            else:
                failed += 1
        except Exception:
            failed += 1

    msg = f"Killed {killed} beacon(s)"
    if failed:
        msg += f", {failed} failed"
    flash(msg, "success" if not failed else "warning")
    return redirect(url_for("dashboard.index"))
