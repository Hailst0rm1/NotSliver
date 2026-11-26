"""Results routes: loot browser, file viewer, download, delete, rename."""

from pathlib import Path

from flask import Blueprint, render_template, request, send_file, abort, redirect, url_for, flash

from ...core.database import get_db, execute_write, get_all_engagements
from ...core import sliver_client, task_manager
from ...core.output_parser import parse_output, severity_counts_for

bp = Blueprint("results", __name__)


def _read_loot_text(item: dict) -> str | None:
    """Read loot content as text for parsing. Returns None for binary/missing."""
    if item.get("content"):
        return item["content"]
    fp = item.get("file_path", "")
    if fp and Path(fp).exists():
        try:
            raw = Path(fp).read_bytes()
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                return raw.decode("utf-16", errors="replace")
            if raw[:3] == b"\xef\xbb\xbf":
                return raw[3:].decode("utf-8", errors="replace")
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return None
    return None


@bp.route("/")
def index():
    db = get_db()
    filter_session = request.args.get("session_id", "")
    filter_type = request.args.get("loot_type", "")
    filter_op = request.args.get("operation_id", "")
    filter_engagement = request.args.get("engagement_id", "")
    filter_source = request.args.get("source", "")
    filter_starred = request.args.get("starred", "")

    query = "SELECT * FROM loot WHERE 1=1"
    params = []

    if filter_starred:
        query += " AND starred = 1"
    if filter_session:
        query += " AND session_id = ?"
        params.append(filter_session)
    if filter_source:
        query += " AND source = ?"
        params.append(filter_source)
    if filter_type:
        query += " AND loot_type = ?"
        params.append(filter_type)
    if filter_op:
        query += " AND operation_id = ?"
        params.append(filter_op)
    if filter_engagement:
        query += " AND engagement_id = ?"
        params.append(filter_engagement)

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

    # Resolve username: prefer Sliver cache, then DB fallback
    needs_username = []
    for item in loot_items:
        cached = sliver_client.get_username_for_session(item["session_id"])
        if cached:
            item["username"] = cached
        else:
            needs_username.append(item)
    if needs_username:
        username_map = {}
        try:
            for row in db.execute("SELECT id, username FROM sessions WHERE username IS NOT NULL").fetchall():
                username_map[row["id"]] = row["username"]
            for row in db.execute("SELECT id, username FROM beacons WHERE username IS NOT NULL").fetchall():
                username_map[row["id"]] = row["username"]
        except Exception:
            pass
        for item in needs_username:
            item["username"] = username_map.get(item["session_id"], "")

    # Compute severity counts for items that have a parseable action_id
    for item in loot_items:
        action_id = item.get("action_id", "")
        if not action_id:
            item["severity_counts"] = None
            continue
        text = _read_loot_text(item)
        item["severity_counts"] = severity_counts_for(text, action_id) if text else None

    # Resolve engagement names
    engagements = get_all_engagements()
    engagement_map = {eng["id"]: eng["name"] for eng in engagements}
    for item in loot_items:
        item["engagement_name"] = engagement_map.get(item.get("engagement_id"), "")

    sessions = [
        dict(r) for r in db.execute(
            "SELECT DISTINCT session_id FROM loot WHERE session_id IS NOT NULL"
        ).fetchall()
    ]
    loot_types = [
        dict(r) for r in db.execute("SELECT DISTINCT loot_type FROM loot").fetchall()
    ]

    return render_template(
        "results/index.html",
        loot_items=loot_items,
        sessions=sessions,
        loot_types=loot_types,
        engagements=engagements,
        filter_session=filter_session,
        filter_type=filter_type,
        filter_engagement=filter_engagement,
        filter_source=filter_source,
        filter_starred=filter_starred,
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

    # For autorecon enumeration loot the file_path is a directory — skip.
    # PEAS enumeration loot has an actual file, so still read it.
    if item.get("loot_type") == "enumeration" and item.get("file_path") and not Path(item["file_path"]).is_file():
        pass
    elif item.get("content"):
        file_content = item["content"]
    elif item.get("file_path") and Path(item["file_path"]).is_file():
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

    # ParsingPeas HTML report tab
    has_report = bool(item.get("report_path") and Path(item["report_path"]).exists())
    detail_tab = request.args.get("tab", "output")

    # Run output parser for structured findings
    parse_result = None
    action_id = item.get("action_id", "")
    if action_id and file_content:
        parse_result = parse_output(file_content, action_id)

    # For enumeration loot, look up the scan record for file tree
    enum_scan = None
    if item.get("loot_type") == "enumeration":
        scan_id = item.get("session_id", "")  # scan_id stored as session_id
        if scan_id:
            row = db.execute(
                "SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if row:
                enum_scan = dict(row)

    return render_template(
        "results/detail.html", item=item, file_content=file_content,
        op_logs=op_logs, hostname=hostname, is_html=is_html,
        parse_result=parse_result, enum_scan=enum_scan,
        has_report=has_report, detail_tab=detail_tab,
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


@bp.route("/report/<int:loot_id>")
def report(loot_id):
    """Serve the ParsingPeas HTML report inline (for iframe rendering)."""
    db = get_db()
    item = db.execute("SELECT report_path FROM loot WHERE id=?", (loot_id,)).fetchone()
    if not item or not item["report_path"]:
        abort(404)
    report_path = Path(item["report_path"])
    if report_path.exists():
        return send_file(str(report_path), as_attachment=False)
    abort(404)


@bp.route("/report-asset/<int:loot_id>/<path:filename>")
def report_asset(loot_id, filename):
    """Serve companion files (JSON) for ParsingPeas HTML reports."""
    db = get_db()
    item = db.execute("SELECT report_path FROM loot WHERE id=?", (loot_id,)).fetchone()
    if not item or not item["report_path"]:
        abort(404)
    report_dir = Path(item["report_path"]).parent.resolve()
    asset_path = (report_dir / filename).resolve()
    # Path traversal protection
    if not str(asset_path).startswith(str(report_dir)):
        abort(403)
    if not asset_path.exists():
        abort(404)
    return send_file(str(asset_path), as_attachment=False)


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


def _delete_loot_item(loot_id: int) -> bool:
    """Delete a loot item from DB and remove its file from disk."""
    db = get_db()
    item = db.execute("SELECT * FROM loot WHERE id=?", (loot_id,)).fetchone()
    if not item:
        return False
    item = dict(item)
    # Remove file from disk
    fp = item.get("file_path", "")
    if fp:
        p = Path(fp)
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    execute_write("DELETE FROM loot WHERE id=?", (loot_id,))
    return True


@bp.route("/delete", methods=["POST"])
def delete_selected():
    """Delete selected loot entries (bulk or all)."""
    db = get_db()
    delete_all = request.form.get("delete_all")

    if delete_all:
        items = db.execute("SELECT id FROM loot").fetchall()
        count = 0
        for row in items:
            if _delete_loot_item(row["id"]):
                count += 1
        flash(f"Deleted {count} result(s)", "success")
    else:
        loot_ids = request.form.getlist("loot_ids")
        count = 0
        for lid in loot_ids:
            try:
                if _delete_loot_item(int(lid)):
                    count += 1
            except (ValueError, TypeError):
                continue
        if count:
            flash(f"Deleted {count} result(s)", "success")

    return redirect(url_for("results.index"))


@bp.route("/rename/<int:loot_id>", methods=["POST"])
def rename(loot_id):
    """Rename a loot entry."""
    db = get_db()
    item = db.execute("SELECT * FROM loot WHERE id=?", (loot_id,)).fetchone()
    if not item:
        abort(404)

    new_name = request.form.get("name", "").strip()
    if not new_name:
        flash("Name cannot be empty", "error")
        return redirect(url_for("results.index"))

    execute_write("UPDATE loot SET name=? WHERE id=?", (new_name, loot_id))
    flash(f"Renamed to '{new_name}'", "success")
    return redirect(url_for("results.index"))


@bp.route("/<int:loot_id>/assign-engagement", methods=["POST"])
def assign_engagement(loot_id):
    """Assign or change engagement for a loot item."""
    db = get_db()
    item = db.execute("SELECT id FROM loot WHERE id=?", (loot_id,)).fetchone()
    if not item:
        abort(404)

    engagement_id = request.form.get("engagement_id", "").strip() or None
    execute_write(
        "UPDATE loot SET engagement_id=? WHERE id=?",
        (engagement_id, loot_id),
    )
    flash("Engagement updated", "success")
    return redirect(url_for("results.detail", loot_id=loot_id))
