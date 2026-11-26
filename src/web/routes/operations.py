"""Operations routes: configurable action-based operations system."""

import json
import logging

from flask import Blueprint, render_template, request, redirect, url_for, flash

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client, task_manager
from ...core import config as app_config
from ...core.database import get_db, get_active_engagement_id, get_engagement_variables
from ...core.config_file import load_execution_settings, save_execution_settings
from ...operations.action_runner import run_action_batch

logger = logging.getLogger(__name__)

bp = Blueprint("operations", __name__)


def _error_partial(message: str) -> str:
    """Return an HTML error fragment for HTMX responses."""
    return f'<div class="notification notification-error">{message}</div>'


def _load_actions_grouped():
    """Load action templates from DB, grouped by platform -> group_name."""
    db = get_db()
    rows = db.execute(
        "SELECT * FROM action_templates ORDER BY platform, group_name, sort_order, name"
    ).fetchall()

    # Resolve dynamic defaults
    scripts_dir = str(app_config.SCRIPTS_DIR) + "/"

    # Read C2 IP from active engagement's variables
    c2_ip = ""
    try:
        active_eid = get_active_engagement_id()
        if active_eid:
            eng_vars = get_engagement_variables(active_eid)
            c2_ip = eng_vars.get("C2", "")
    except Exception:
        pass

    grouped = {}
    for row in rows:
        action = dict(row)
        # Parse parameters JSON and substitute dynamic defaults
        params_parsed = json.loads(action["parameters"]) if action["parameters"] else []
        for p in params_parsed:
            if isinstance(p.get("default"), str):
                if "{scripts_dir}" in p["default"]:
                    p["default"] = p["default"].replace("{scripts_dir}", scripts_dir)
                if "{c2_ip}" in p["default"]:
                    p["default"] = p["default"].replace("{c2_ip}", c2_ip)
            if isinstance(p.get("dynamic_default"), dict):
                for k, v in p["dynamic_default"].items():
                    if isinstance(v, str):
                        if "{scripts_dir}" in v:
                            p["dynamic_default"][k] = v.replace("{scripts_dir}", scripts_dir)
                        if "{c2_ip}" in v:
                            p["dynamic_default"][k] = v.replace("{c2_ip}", c2_ip)
        action["params_parsed"] = params_parsed
        platform = action["platform"]
        group = action["group_name"]
        grouped.setdefault(platform, {}).setdefault(group, []).append(action)

    return grouped


def _enrich_ops(ops, sessions, beacons):
    """Add hostname and action_names to operation dicts for display."""
    hostname_map = {}
    for s in sessions:
        hostname_map[s.ID] = s.Hostname
    for b in beacons:
        hostname_map[b.ID] = b.Hostname

    action_name_map = {}
    try:
        db = get_db()
        for row in db.execute("SELECT id, name FROM action_templates").fetchall():
            action_name_map[row["id"]] = row["name"]
    except Exception:
        pass

    for op in ops:
        target_id = op.get("session_id", "")
        op["hostname"] = hostname_map.get(target_id, "")

        action_names = []
        try:
            params = json.loads(op.get("parameters", "{}") or "{}")
            for aid in params.get("action_ids", []):
                action_names.append(action_name_map.get(aid, aid))
        except (json.JSONDecodeError, TypeError):
            pass
        op["action_names"] = action_names

    return ops


@bp.route("/")
def index():
    sessions = []
    beacons = []
    connected = False
    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
        if connected:
            sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
            beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        pass

    recent_ops = task_manager.get_recent_operations(limit=20)
    recent_ops = _enrich_ops(recent_ops, sessions, beacons)
    actions_grouped = _load_actions_grouped()

    exec_settings = load_execution_settings()

    return render_template(
        "operations/index.html",
        sessions=sessions,
        beacons=beacons,
        operations=recent_ops,
        actions_grouped=actions_grouped,
        connected=connected,
        exec_settings=exec_settings,
    )


@bp.route("/run", methods=["POST"])
def run_operations():
    is_htmx = request.headers.get("HX-Request")

    # Check Sliver connection
    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
    except Exception:
        connected = False

    if not connected:
        msg = "Not connected to Sliver server. Connect via Settings first."
        if is_htmx:
            return _error_partial(msg)
        flash(msg, "error")
        return redirect(url_for("operations.index"))

    target_id = request.form.get("target_id")
    target_type = request.form.get("target_type", "session")

    if not target_id:
        msg = "No target selected"
        if is_htmx:
            return _error_partial(msg)
        flash(msg, "error")
        return redirect(url_for("operations.index"))

    # Collect selected action IDs
    action_ids = request.form.getlist("action_ids")
    if not action_ids:
        msg = "No actions selected"
        if is_htmx:
            return _error_partial(msg)
        flash(msg, "error")
        return redirect(url_for("operations.index"))

    # Collect per-action parameters
    param_values = {}
    for key, value in request.form.items():
        # Pattern: param__{action_id}__{param_name}
        if key.startswith("param__"):
            parts = key.split("__", 2)
            if len(parts) == 3:
                _, aid, pname = parts
                param_values.setdefault(aid, {})[pname] = value

    # Collect global execution settings
    process_config = {}
    for key, value in request.form.items():
        if key.startswith("process_config__"):
            pname = key.split("__", 1)[1]
            process_config[pname] = value

    # Persist execution settings to YAML config
    save_execution_settings(process_config)

    params = {
        "action_ids": action_ids,
        "target_type": target_type,
        "param_values": param_values,
        "process_config": process_config,
    }

    try:
        op_id = task_manager.create_operation("actions", target_id, params)
        task_manager.submit_operation(op_id, run_action_batch, target_id, params)
        logger.info(f"Action batch ({len(action_ids)} actions) started on {target_type} {target_id[:8]}")
    except Exception as e:
        logger.error(f"Failed to start action batch: {e}", exc_info=True)
        if is_htmx:
            return _error_partial(f"Failed to start operation: {e}")
        flash(f"Failed to start operation: {e}", "error")
        return redirect(url_for("operations.index"))

    if is_htmx:
        return render_template("operations/_status.html", op_id=op_id, status="running")

    flash(f"Operation started ({len(action_ids)} actions)", "success")
    return redirect(url_for("operations.index"))


@bp.route("/<op_id>/cancel", methods=["POST"])
def cancel_operation(op_id: str):
    is_htmx = request.headers.get("HX-Request")
    success = task_manager.cancel_operation(op_id)

    if is_htmx:
        # Return updated status bar; pollers will flush remaining logs
        status = "cancelled" if success else "failed"
        return render_template(
            "operations/_status_bar.html",
            op_id=op_id, status=status,
        )

    if success:
        flash("Operation cancelled", "success")
    else:
        flash("Could not cancel operation", "error")
    return redirect(url_for("operations.index"))
