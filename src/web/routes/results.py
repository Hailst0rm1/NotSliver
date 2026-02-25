"""Results routes: loot browser, file viewer, download."""

from pathlib import Path

from flask import Blueprint, render_template, request, send_file, abort

from ...core.database import get_db
from ...core import sliver_client, task_manager

bp = Blueprint("results", __name__)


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
    loot_items = [dict(r) for r in db.execute(query, params).fetchall()]

    # Resolve hostname: prefer stored value, then Sliver cache, then DB lookup
    needs_lookup = [item for item in loot_items if not item.get("hostname")]
    if needs_lookup:
        # Try Sliver session cache first (always has hostname)
        still_missing = []
        for item in needs_lookup:
            cached = sliver_client.get_hostname_for_session(item["session_id"])
            if cached:
                item["hostname"] = cached
            else:
                still_missing.append(item)
        # Fall back to DB for any remaining
        if still_missing:
            hostname_map = {}
            try:
                for row in db.execute("SELECT id, hostname FROM sessions WHERE hostname IS NOT NULL").fetchall():
                    hostname_map[row["id"]] = row["hostname"]
                for row in db.execute("SELECT id, hostname FROM beacons WHERE hostname IS NOT NULL").fetchall():
                    hostname_map[row["id"]] = row["hostname"]
            except Exception:
                pass
            for item in still_missing:
                item["hostname"] = hostname_map.get(item["session_id"], "")

    sessions = [
        dict(r) for r in db.execute("SELECT DISTINCT session_id FROM loot").fetchall()
    ]
    loot_types = [
        dict(r) for r in db.execute("SELECT DISTINCT loot_type FROM loot").fetchall()
    ]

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
    try:
        numeric_id = int(loot_id)
    except (ValueError, TypeError):
        abort(404)

    db = get_db()
    item = db.execute("SELECT * FROM loot WHERE id=?", (numeric_id,)).fetchone()
    if not item:
        abort(404)

    item = dict(item)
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

    # Prefer stored hostname, then Sliver cache, then DB lookup
    hostname = item.get("hostname") or ""
    if not hostname:
        hostname = sliver_client.get_hostname_for_session(item.get("session_id", ""))
    if not hostname:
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

    # Detect HTML files for iframe rendering
    is_html = False
    if item.get("file_path"):
        is_html = Path(item["file_path"]).suffix.lower() in (".html", ".htm")

    return render_template(
        "results/detail.html", item=item, file_content=file_content,
        op_logs=op_logs, hostname=hostname, is_html=is_html,
    )


@bp.route("/raw/<loot_id>")
def raw(loot_id):
    """Serve a loot file inline (for iframe rendering of HTML reports)."""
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
        return send_file(item["file_path"], as_attachment=False)

    abort(404)


@bp.route("/download/<loot_id>")
def download(loot_id):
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
