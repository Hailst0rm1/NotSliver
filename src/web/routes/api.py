"""API routes: HTMX polling endpoints returning HTML partials."""

from flask import Blueprint, render_template, make_response

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client, task_manager
from ...core.database import get_db

bp = Blueprint("api", __name__)


@bp.route("/sessions/table")
def sessions_table():
    sessions = []
    try:
        sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
    except Exception:
        pass
    return render_template("sessions/_table.html", sessions=sessions)


@bp.route("/beacons/table")
def beacons_table():
    beacons = []
    try:
        beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        pass
    return render_template("beacons/_table.html", beacons=beacons)


@bp.route("/dashboard/sessions")
def dashboard_sessions():
    from .dashboard import _get_priv_map
    sessions = []
    try:
        sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
    except Exception:
        pass
    priv_map = _get_priv_map()
    return render_template("dashboard/_sessions_table.html", sessions=sessions, priv_map=priv_map)


@bp.route("/dashboard/beacons")
def dashboard_beacons():
    from .dashboard import _get_priv_map
    beacons = []
    try:
        beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        pass
    priv_map = _get_priv_map()
    return render_template("dashboard/_beacons_table.html", beacons=beacons, priv_map=priv_map)


@bp.route("/operations/<op_id>/log")
def operation_log(op_id: str):
    op = task_manager.get_operation(op_id)
    logs = task_manager.get_operation_logs(op_id)

    response = make_response(
        render_template("operations/_log.html", operation=op, logs=logs)
    )

    if op and op["status"] in ("completed", "failed", "cancelled"):
        response.status_code = 286  # Tells HTMX to stop polling

    return response


@bp.route("/operations/<op_id>/status")
def operation_status(op_id: str):
    op = task_manager.get_operation(op_id)
    status = op["status"] if op else "unknown"
    return render_template("operations/_status.html", op_id=op_id, status=status)


@bp.route("/status")
def connection_status():
    connected = False
    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
    except Exception:
        pass
    if connected:
        return '<span class="badge badge-connected">Connected</span>'
    return '<span class="badge badge-disconnected">Disconnected</span>'


@bp.route("/results/list")
def results_list():
    db = get_db()
    local_items = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM loot ORDER BY collected_at DESC LIMIT 50"
        ).fetchall()
    ]
    for item in local_items:
        item["source"] = "local"

    # Merge server-side loot
    try:
        server_items = submit_async_wait(sliver_client.server_loot_list(), timeout=5)
    except Exception:
        server_items = []

    loot_items = local_items + server_items
    return render_template("results/_list.html", loot_items=loot_items)
