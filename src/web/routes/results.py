"""Results routes: loot browser, file viewer, download."""

import io
from pathlib import Path

from flask import Blueprint, render_template, request, send_file, abort

from ...core.database import get_db
from ...core import sliver_client, task_manager
from ...core.async_bridge import submit_async_wait

bp = Blueprint("results", __name__)


def _fetch_server_loot() -> list[dict]:
    """Fetch loot from the Sliver server, returning [] on failure."""
    try:
        return submit_async_wait(sliver_client.server_loot_list(), timeout=5)
    except Exception:
        return []


@bp.route("/")
def index():
    db = get_db()
    filter_session = request.args.get("session_id", "")
    filter_type = request.args.get("loot_type", "")
    filter_op = request.args.get("operation_id", "")

    query = "SELECT * FROM loot WHERE 1=1"
    params = []

    if filter_session:
        query += " AND session_id = ?"
        params.append(filter_session)
    if filter_type:
        query += " AND loot_type = ?"
        params.append(filter_type)
    if filter_op:
        query += " AND operation_id = ?"
        params.append(filter_op)

    query += " ORDER BY collected_at DESC LIMIT 100"
    local_items = [dict(r) for r in db.execute(query, params).fetchall()]

    for item in local_items:
        item["source"] = "local"

    # Build hostname map from DB sessions + beacons tables
    hostname_map = {}
    try:
        for row in db.execute("SELECT id, hostname FROM sessions WHERE hostname IS NOT NULL").fetchall():
            hostname_map[row["id"]] = row["hostname"]
        for row in db.execute("SELECT id, hostname FROM beacons WHERE hostname IS NOT NULL").fetchall():
            hostname_map[row["id"]] = row["hostname"]
    except Exception:
        pass

    for item in local_items:
        item["hostname"] = hostname_map.get(item["session_id"], "")

    # Merge server-side loot (skip if filtering by session/operation which don't apply)
    server_items = []
    if not filter_session and not filter_op:
        all_server = _fetch_server_loot()
        if filter_type:
            all_server = [s for s in all_server if s["loot_type"] == filter_type]
        server_items = all_server

    loot_items = local_items + server_items

    sessions = [
        dict(r) for r in db.execute("SELECT DISTINCT session_id FROM loot").fetchall()
    ]
    loot_types = [
        dict(r) for r in db.execute("SELECT DISTINCT loot_type FROM loot").fetchall()
    ]
    # Add server-only loot types to filter dropdown
    server_types = {s["loot_type"] for s in server_items}
    local_types = {t["loot_type"] for t in loot_types}
    for st in server_types - local_types:
        loot_types.append({"loot_type": st})

    return render_template(
        "results/index.html",
        loot_items=loot_items,
        sessions=sessions,
        loot_types=loot_types,
        filter_session=filter_session,
        filter_type=filter_type,
    )


@bp.route("/<loot_id>")
def detail(loot_id):
    # Server-side loot
    if isinstance(loot_id, str) and loot_id.startswith("srv-"):
        server_id = loot_id[4:]
        try:
            item = submit_async_wait(
                sliver_client.server_loot_content(server_id), timeout=10
            )
        except Exception:
            item = None
        if not item:
            abort(404)
        return render_template(
            "results/detail.html", item=item, file_content=item.get("content"),
            op_logs=[], hostname="",
        )

    # Local DB loot
    try:
        numeric_id = int(loot_id)
    except (ValueError, TypeError):
        abort(404)

    db = get_db()
    item = db.execute("SELECT * FROM loot WHERE id=?", (numeric_id,)).fetchone()
    if not item:
        abort(404)

    item = dict(item)
    item["source"] = "local"
    file_content = None

    if item.get("content"):
        file_content = item["content"]
    elif item.get("file_path") and Path(item["file_path"]).exists():
        try:
            raw = Path(item["file_path"]).read_bytes()
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                file_content = raw.decode("utf-16", errors="replace")
            elif raw[:3] == b"\xef\xbb\xbf":
                file_content = raw[3:].decode("utf-8", errors="replace")
            else:
                file_content = raw.decode("utf-8", errors="replace")
        except Exception:
            file_content = "(binary file)"

    op_logs = []
    if item.get("operation_id"):
        op_logs = task_manager.get_operation_logs(
            item["operation_id"], action_id=item.get("action_id")
        )

    hostname = ""
    try:
        for table in ("sessions", "beacons"):
            row = db.execute(
                f"SELECT hostname FROM {table} WHERE id = ?", (item["session_id"],)
            ).fetchone()
            if row and row["hostname"]:
                hostname = row["hostname"]
                break
    except Exception:
        pass

    return render_template(
        "results/detail.html", item=item, file_content=file_content,
        op_logs=op_logs, hostname=hostname,
    )


@bp.route("/download/<loot_id>")
def download(loot_id):
    # Server-side loot download
    if isinstance(loot_id, str) and loot_id.startswith("srv-"):
        server_id = loot_id[4:]
        try:
            item = submit_async_wait(
                sliver_client.server_loot_content(server_id), timeout=10
            )
        except Exception:
            item = None
        if not item or not item.get("data"):
            abort(404)
        return send_file(
            io.BytesIO(item["data"]),
            as_attachment=True,
            download_name=item.get("file_name") or item.get("name") or "loot",
        )

    # Local DB loot download
    try:
        numeric_id = int(loot_id)
    except (ValueError, TypeError):
        abort(404)

    db = get_db()
    item = db.execute("SELECT * FROM loot WHERE id=?", (numeric_id,)).fetchone()
    if not item:
        abort(404)

    item = dict(item)
    if item.get("file_path") and Path(item["file_path"]).exists():
        return send_file(item["file_path"], as_attachment=True, download_name=item["name"])

    abort(404)
