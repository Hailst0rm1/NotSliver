"""API routes: HTMX polling endpoints returning HTML partials."""

import os
from pathlib import Path

from flask import Blueprint, render_template, make_response, request, jsonify, abort

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client, task_manager
from ...core.config import LSASSY_TICKETS_DIR
from ...core.database import get_db, execute_write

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
    from .dashboard import _get_priv_map, _get_process_map, _get_ip_map
    from ...core.database import get_username_map
    sessions = []
    try:
        sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
    except Exception:
        pass
    priv_map = _get_priv_map()
    process_map = _get_process_map()
    username_map = get_username_map()
    ip_map = _get_ip_map()
    return render_template("dashboard/_sessions_table.html", sessions=sessions, priv_map=priv_map, process_map=process_map, username_map=username_map, ip_map=ip_map)


@bp.route("/dashboard/beacons")
def dashboard_beacons():
    from .dashboard import _get_priv_map, _get_process_map, _get_ip_map
    from ...core.database import get_username_map
    beacons = []
    try:
        beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        pass
    priv_map = _get_priv_map()
    process_map = _get_process_map()
    username_map = get_username_map()
    ip_map = _get_ip_map()
    return render_template("dashboard/_beacons_table.html", beacons=beacons, priv_map=priv_map, process_map=process_map, username_map=username_map, ip_map=ip_map)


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


@bp.route("/operations/<op_id>/output")
def operation_output(op_id: str):
    """Return only output-level log entries for the inline output panel."""
    op = task_manager.get_operation(op_id)
    logs = task_manager.get_operation_logs(op_id)
    output_logs = [l for l in logs if l.get("level") == "output"]

    response = make_response(
        render_template("operations/_output.html", operation=op, logs=output_logs)
    )

    if op and op["status"] in ("completed", "failed", "cancelled"):
        response.status_code = 286

    return response


@bp.route("/operations/<op_id>/status")
def operation_status(op_id: str):
    op = task_manager.get_operation(op_id)
    status = op["status"] if op else "unknown"
    logs = []
    output_logs = []
    if status in ("completed", "failed", "cancelled"):
        logs = task_manager.get_operation_logs(op_id)
        output_logs = [l for l in logs if l.get("level") == "output"]
    response = make_response(
        render_template(
            "operations/_status.html",
            op_id=op_id,
            status=status,
            logs=logs,
            output_logs=output_logs,
            operation=op,
        )
    )
    if status in ("completed", "failed", "cancelled", "unknown"):
        response.status_code = 286
    return response


@bp.route("/operations/<op_id>/log-append")
def operation_log_append(op_id: str):
    """Return new log entries since cursor for append-mode polling."""
    after_id = request.args.get("after", 0, type=int)
    op = task_manager.get_operation(op_id)
    logs = task_manager.get_operation_logs(op_id, after_id=after_id)
    is_final = op and op["status"] in ("completed", "failed", "cancelled")
    cursor = logs[-1]["id"] if logs else after_id
    return render_template(
        "operations/_log_append.html",
        op_id=op_id, logs=logs, cursor=cursor,
        is_final=is_final, operation=op,
    )


@bp.route("/operations/<op_id>/output-append")
def operation_output_append(op_id: str):
    """Return new output entries since cursor for append-mode polling."""
    after_id = request.args.get("after", 0, type=int)
    op = task_manager.get_operation(op_id)
    all_logs = task_manager.get_operation_logs(op_id, after_id=after_id)
    output_logs = [l for l in all_logs if l.get("level") == "output"]
    is_final = op and op["status"] in ("completed", "failed", "cancelled")
    # Cursor uses the max id from ALL logs (not just output), so we don't re-scan non-output logs
    cursor = all_logs[-1]["id"] if all_logs else after_id
    return render_template(
        "operations/_output_append.html",
        op_id=op_id, logs=output_logs, cursor=cursor,
        is_final=is_final,
    )


@bp.route("/operations/<op_id>/badge")
def operation_badge(op_id: str):
    """Return just a status badge span for the Recent Operations table."""
    op = task_manager.get_operation(op_id)
    status = op["status"] if op else "unknown"
    html = f'<span class="badge badge-{status}">{status}</span>'
    response = make_response(html)
    if status in ("completed", "failed", "cancelled", "unknown"):
        response.status_code = 286
    return response


@bp.route("/operations/<op_id>/status-bar")
def operation_status_bar(op_id: str):
    """Return just the status bar div for lightweight polling."""
    op = task_manager.get_operation(op_id)
    status = op["status"] if op else "unknown"
    response = make_response(
        render_template("operations/_status_bar.html", op_id=op_id, status=status)
    )
    if status in ("completed", "failed", "cancelled", "unknown"):
        response.status_code = 286
    return response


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


@bp.route("/implant-state")
def implant_state():
    """Lightweight endpoint returning current session/beacon IDs and status for notifications."""
    sessions = []
    beacons = []
    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
        if connected:
            sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
            beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        pass
    return jsonify({
        "sessions": {s.ID: {"name": s.Name, "hostname": s.Hostname, "dead": s.IsDead} for s in sessions},
        "beacons": {b.ID: {"name": b.Name, "hostname": b.Hostname, "dead": b.IsDead} for b in beacons},
    })


@bp.route("/results/list")
def results_list():
    db = get_db()
    loot_items = [
        dict(r)
        for r in db.execute(
            "SELECT * FROM loot ORDER BY collected_at DESC LIMIT 50"
        ).fetchall()
    ]
    return render_template("results/_list.html", loot_items=loot_items)


# --- Enumeration API ---

@bp.route("/enumeration/<scan_id>/log")
def enumeration_log(scan_id: str):
    """Return rendered log HTML for HTMX polling. Status 286 stops polling."""
    db = get_db()
    scan = db.execute(
        "SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)
    ).fetchone()
    if not scan:
        abort(404)

    op = task_manager.get_operation(scan["operation_id"])
    logs = task_manager.get_operation_logs(scan["operation_id"])

    response = make_response(
        render_template("operations/_log.html", operation=op, logs=logs)
    )

    if op and op["status"] in ("completed", "failed", "cancelled"):
        response.status_code = 286

    return response


@bp.route("/enumeration/<scan_id>/files")
def enumeration_files(scan_id: str):
    """Return JSON file tree of the scan output directory."""
    db = get_db()
    scan = db.execute(
        "SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)
    ).fetchone()
    if not scan:
        abort(404)

    output_dir = Path(scan["output_dir"])
    if not output_dir.exists():
        return jsonify([])

    tree = _walk_dir(output_dir, output_dir)
    return jsonify(tree)


@bp.route("/enumeration/<scan_id>/scans-view")
def enumeration_scans_view(scan_id: str):
    """Return simplified scans-focused view of the output directory."""
    db = get_db()
    scan = db.execute(
        "SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)
    ).fetchone()
    if not scan:
        abort(404)

    output_dir = Path(scan["output_dir"])
    if not output_dir.exists():
        return jsonify([])

    # Get starred files for this scan
    starred_rows = db.execute(
        "SELECT file_path FROM starred_files WHERE scan_id = ?", (scan_id,)
    ).fetchall()
    starred_paths = {row["file_path"] for row in starred_rows}

    hosts = _build_scans_view(output_dir)

    # Annotate files with starred state
    for host in hosts:
        for entry in host.get("children", []):
            if entry["type"] == "file":
                entry["starred"] = entry["path"] in starred_paths
            elif entry["type"] == "port":
                for f in entry.get("children", []):
                    f["starred"] = f["path"] in starred_paths

    return jsonify(hosts)


@bp.route("/enumeration/<scan_id>/file")
def enumeration_file_content(scan_id: str):
    """Return file content as JSON. Path-traversal protected."""
    db = get_db()
    scan = db.execute(
        "SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)
    ).fetchone()
    if not scan:
        abort(404)

    rel_path = request.args.get("path", "")
    if not rel_path:
        abort(400)

    output_dir = Path(scan["output_dir"]).resolve()
    target = (output_dir / rel_path).resolve()

    # Path traversal protection
    if not str(target).startswith(str(output_dir)):
        abort(403)

    if not target.is_file():
        abort(404)

    # Size limit: 1MB
    size = target.stat().st_size
    if size > 1_048_576:
        return jsonify({
            "path": rel_path,
            "size": size,
            "content": f"[File too large to display: {size:,} bytes]",
            "truncated": True,
        })

    try:
        content = target.read_text(errors="replace")
    except Exception:
        content = "[Binary file — cannot display]"

    return jsonify({
        "path": rel_path,
        "size": size,
        "content": content,
        "truncated": False,
    })


@bp.route("/enumeration/<scan_id>/file/rename", methods=["POST"])
def enumeration_file_rename(scan_id: str):
    """Rename a file or directory in the scan output directory. Body: {"path": "rel/path", "new_name": "name"}."""
    db = get_db()
    scan = db.execute("SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        abort(404)

    data = request.get_json(silent=True)
    if not data or not data.get("path") or not data.get("new_name"):
        abort(400)

    output_dir = Path(scan["output_dir"]).resolve()
    target = (output_dir / data["path"]).resolve()
    if not str(target).startswith(str(output_dir)):
        abort(403)
    if not target.exists():
        abort(404)

    new_name = data["new_name"].strip()
    if not new_name or "/" in new_name or "\\" in new_name:
        return jsonify({"error": "Invalid filename"}), 400

    new_path = target.parent / new_name
    if not str(new_path.resolve()).startswith(str(output_dir)):
        abort(403)

    try:
        target.rename(new_path)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"ok": True, "new_path": str(new_path.relative_to(output_dir))})


@bp.route("/enumeration/<scan_id>/file/delete", methods=["POST"])
def enumeration_file_delete(scan_id: str):
    """Delete a file or directory in the scan output directory. Body: {"path": "rel/path"}."""
    import shutil

    db = get_db()
    scan = db.execute("SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        abort(404)

    data = request.get_json(silent=True)
    if not data or not data.get("path"):
        abort(400)

    output_dir = Path(scan["output_dir"]).resolve()
    target = (output_dir / data["path"]).resolve()
    if not str(target).startswith(str(output_dir)):
        abort(403)
    # Prevent deleting the output dir itself
    if target == output_dir:
        abort(403)
    if not target.exists():
        abort(404)

    try:
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"ok": True})


@bp.route("/results/<int:loot_id>/star", methods=["POST"])
def results_star(loot_id: int):
    """Toggle starred state on a loot item."""
    db = get_db()
    row = db.execute("SELECT starred FROM loot WHERE id = ?", (loot_id,)).fetchone()
    if not row:
        abort(404)
    new_val = 0 if row["starred"] else 1
    try:
        execute_write("UPDATE loot SET starred = ? WHERE id = ?", (new_val, loot_id))
    except Exception:
        abort(500)
    return jsonify({"starred": bool(new_val), "id": loot_id})


@bp.route("/enumeration/<scan_id>/star", methods=["POST"])
def enumeration_star(scan_id: str):
    """Star a file in a scan. Body: {"path": "relative/path"}."""
    data = request.get_json(silent=True)
    if not data or not data.get("path"):
        abort(400)
    file_path = data["path"]
    try:
        execute_write(
            "INSERT OR IGNORE INTO starred_files (scan_id, file_path) VALUES (?, ?)",
            (scan_id, file_path),
        )
    except Exception:
        abort(500)
    return jsonify({"starred": True, "path": file_path})


@bp.route("/enumeration/<scan_id>/star", methods=["DELETE"])
def enumeration_unstar(scan_id: str):
    """Unstar a file in a scan. Body: {"path": "relative/path"}."""
    data = request.get_json(silent=True)
    if not data or not data.get("path"):
        abort(400)
    file_path = data["path"]
    try:
        execute_write(
            "DELETE FROM starred_files WHERE scan_id = ? AND file_path = ?",
            (scan_id, file_path),
        )
    except Exception:
        abort(500)
    return jsonify({"starred": False, "path": file_path})


# --- Engagement OUTDIR file browser (atm output) ---

def _engagement_outdir(engagement_id: str) -> Path | None:
    """Resolve an engagement's OUTDIR variable to a Path, or None if unset."""
    row = get_db().execute(
        "SELECT value FROM engagement_variables WHERE engagement_id = ? AND name = 'OUTDIR'",
        (engagement_id,),
    ).fetchone()
    if not row or not row["value"]:
        return None
    return Path(row["value"]).resolve()


def _safe_target(output_dir: Path, rel_path: str) -> Path:
    """Resolve rel_path under output_dir, aborting 403 on path traversal."""
    target = (output_dir / rel_path).resolve()
    if not str(target).startswith(str(output_dir)):
        abort(403)
    return target


def _engagement_domain(engagement_id: str) -> str:
    row = get_db().execute(
        "SELECT value FROM engagement_variables WHERE engagement_id = ? AND name = 'DOMAIN'",
        (engagement_id,),
    ).fetchone()
    return row["value"] if row and row["value"] else ""


def _ticket_tree(domain: str) -> list[dict]:
    """Virtual tree children for lsassy ccache tickets, filtered to the engagement
    domain (first label) when DOMAIN is set. Paths are prefixed '@tickets/'."""
    if not LSASSY_TICKETS_DIR.is_dir():
        return []
    dlabel = domain.split(".")[0].lower() if domain else ""
    children = []
    for p in sorted(LSASSY_TICKETS_DIR.glob("*.ccache"), key=lambda q: q.name.lower()):
        if dlabel:
            parts = p.stem.split("_")
            t_domain = parts[1] if len(parts) > 1 else ""
            if t_domain and t_domain.split(".")[0].lower() != dlabel:
                continue
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        children.append({"name": p.name, "type": "file", "path": "@tickets/" + p.name, "size": size})
    return children


def _ticket_summary(path: Path) -> str:
    """Human-readable summary of an lsassy ccache (binary) for the file viewer."""
    parts = path.stem.split("_")
    lines = ["Kerberos ccache ticket", "", f"Path: {path}"]
    if len(parts) >= 3:
        lines += [f"Type: {parts[0]}", f"Domain: {parts[1]}", f"Username: {parts[2]}"]
    if len(parts) >= 6:
        service = " ".join(parts[3:-3])
        if service:
            lines.append(f"Service: {service}")
        lines.append(f"Host: {parts[-2]}")
        ts = parts[-1]
        if len(ts) == 14 and ts.isdigit():
            lines.append(f"Captured: {ts[0:4]}-{ts[4:6]}-{ts[6:8]} {ts[8:10]}:{ts[10:12]}:{ts[12:14]}")
    lines += ["", "Paste the path above into a credential set's Ticket field, or export it as KRB5CCNAME."]
    return "\n".join(lines)


@bp.route("/engagements/<engagement_id>/outdir/files")
def engagement_outdir_files(engagement_id: str):
    """JSON file tree of the engagement OUTDIR (atm output) plus a virtual
    'Kerberos tickets' folder listing matching lsassy ccache exports."""
    output_dir = _engagement_outdir(engagement_id)
    tree = _walk_dir(output_dir, output_dir) if output_dir and output_dir.exists() else []
    tickets = _ticket_tree(_engagement_domain(engagement_id))
    if tickets:
        tree.append({"name": f"Kerberos tickets (lsassy) — {len(tickets)}", "type": "dir",
                     "path": "@tickets", "children": tickets})
    return jsonify(tree)


@bp.route("/engagements/<engagement_id>/outdir/file")
def engagement_outdir_file(engagement_id: str):
    """Return a file's content from the engagement OUTDIR, or a summary for a
    virtual '@tickets/...' lsassy ccache. Path-traversal protected."""
    rel_path = request.args.get("path", "")
    if not rel_path:
        abort(400)
    if rel_path.startswith("@tickets/"):
        tdir = LSASSY_TICKETS_DIR.resolve()
        target = (tdir / rel_path[len("@tickets/"):]).resolve()
        if not str(target).startswith(str(tdir)) or not target.is_file():
            abort(404)
        return jsonify({"path": rel_path, "size": target.stat().st_size,
                        "content": _ticket_summary(target), "truncated": False})

    output_dir = _engagement_outdir(engagement_id)
    if not output_dir:
        abort(404)
    target = _safe_target(output_dir, rel_path)
    if not target.is_file():
        abort(404)
    size = target.stat().st_size
    if size > 1_048_576:
        return jsonify({"path": rel_path, "size": size,
                        "content": f"[File too large to display: {size:,} bytes]", "truncated": True})
    try:
        content = target.read_text(errors="replace")
    except Exception:
        content = "[Binary file — cannot display]"
    return jsonify({"path": rel_path, "size": size, "content": content, "truncated": False})


@bp.route("/engagements/<engagement_id>/outdir/file/rename", methods=["POST"])
def engagement_outdir_file_rename(engagement_id: str):
    output_dir = _engagement_outdir(engagement_id)
    if not output_dir:
        abort(404)
    data = request.get_json(silent=True)
    if not data or not data.get("path") or not data.get("new_name"):
        abort(400)
    target = _safe_target(output_dir, data["path"])
    if not target.exists():
        abort(404)
    new_name = data["new_name"].strip()
    if not new_name or "/" in new_name or "\\" in new_name:
        return jsonify({"error": "Invalid filename"}), 400
    new_path = target.parent / new_name
    if not str(new_path.resolve()).startswith(str(output_dir)):
        abort(403)
    try:
        target.rename(new_path)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True, "new_path": str(new_path.relative_to(output_dir))})


@bp.route("/engagements/<engagement_id>/outdir/file/delete", methods=["POST"])
def engagement_outdir_file_delete(engagement_id: str):
    import shutil
    output_dir = _engagement_outdir(engagement_id)
    if not output_dir:
        abort(404)
    data = request.get_json(silent=True)
    if not data or not data.get("path"):
        abort(400)
    target = _safe_target(output_dir, data["path"])
    if target == output_dir:
        abort(403)
    if not target.exists():
        abort(404)
    try:
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True})


def _walk_dir_filtered(base: Path, current: Path, exclude_dirs: set = None) -> list[dict]:
    """Recursively walk a directory, skipping directories whose name is in exclude_dirs."""
    entries = []
    try:
        items = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    except PermissionError:
        return entries

    for item in items:
        rel = str(item.relative_to(base))
        if item.is_dir():
            if exclude_dirs and item.name.lower() in exclude_dirs:
                continue
            children = _walk_dir_filtered(base, item, exclude_dirs)
            entries.append({
                "name": item.name,
                "type": "dir",
                "path": rel,
                "children": children,
            })
        else:
            try:
                size = item.stat().st_size
            except OSError:
                size = 0
            if size == 0:
                continue
            entries.append({
                "name": item.name,
                "type": "file",
                "path": rel,
                "size": size,
            })
    return entries


def _walk_dir(base: Path, current: Path) -> list[dict]:
    """Recursively walk a directory and return a JSON-serialisable tree.

    Empty files (0 bytes) are excluded.
    """
    entries = []
    try:
        items = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    except PermissionError:
        return entries

    for item in items:
        rel = str(item.relative_to(base))
        if item.is_dir():
            entries.append({
                "name": item.name,
                "type": "dir",
                "path": rel,
                "children": _walk_dir(base, item),
            })
        else:
            try:
                size = item.stat().st_size
            except OSError:
                size = 0
            if size == 0:
                continue
            entries.append({
                "name": item.name,
                "type": "file",
                "path": rel,
                "size": size,
            })
    return entries


import re as _re

_PORT_DIR_RE = _re.compile(r"^(tcp|udp)(\d+)$", _re.IGNORECASE)


def _build_scans_view(output_dir: Path) -> list[dict]:
    """Build a simplified scans-focused view of the output directory.

    Structure returned per host:
      { name: "192.168.1.1", type: "host", children: [
          { name: "TCP.txt", type: "file", path: "...", size: N },
          { name: "UDP.txt", type: "file", path: "...", size: N },
          { name: "tcp445", type: "port", proto: "tcp", port: 445, children: [
              { name: "file.txt", type: "file", path: "...", size: N }, ...
          ]},
      ]}
    """
    hosts = []
    try:
        top_items = sorted(output_dir.iterdir(), key=lambda p: p.name.lower())
    except PermissionError:
        return hosts

    for host_dir in top_items:
        if not host_dir.is_dir():
            continue
        # Host directories are IP addresses or hostnames
        scans_dir = host_dir / "scans"
        if not scans_dir.is_dir():
            continue

        host_entry = {"name": host_dir.name, "type": "host", "path": str(host_dir.relative_to(output_dir)), "children": []}

        # Add TCP.txt / UDP.txt from host root
        for summary_name in ("TCP.txt", "UDP.txt"):
            summary = host_dir / summary_name
            if summary.is_file():
                try:
                    sz = summary.stat().st_size
                except OSError:
                    sz = 0
                if sz > 0:
                    host_entry["children"].append({
                        "name": summary_name,
                        "type": "file",
                        "path": str(summary.relative_to(output_dir)),
                        "size": sz,
                    })

        # Collect port directories from scans/
        try:
            scan_items = sorted(scans_dir.iterdir(), key=lambda p: p.name.lower())
        except PermissionError:
            scan_items = []

        for port_dir in scan_items:
            if not port_dir.is_dir():
                continue
            m = _PORT_DIR_RE.match(port_dir.name)
            if not m:
                continue

            port_entry = {
                "name": port_dir.name,
                "type": "port",
                "path": str(port_dir.relative_to(output_dir)),
                "proto": m.group(1).lower(),
                "port": int(m.group(2)),
                "children": [],
            }

            # Add files and subdirs inside the port directory, excluding xml/
            port_entry["children"] = _walk_dir_filtered(output_dir, port_dir, exclude_dirs={"xml"})

            if port_entry["children"]:
                host_entry["children"].append(port_entry)

        # Sort ports: TCP.txt/UDP.txt first, then port dirs by port number
        host_entry["children"].sort(
            key=lambda e: (0 if e["type"] == "file" else 1, e.get("port", 0))
        )

        if host_entry["children"]:
            hosts.append(host_entry)

    return hosts


@bp.route("/debug/profile/<profile_name>")
def debug_profile(profile_name):
    """Dump all raw proto fields of a profile for debugging."""
    try:
        data = submit_async_wait(
            sliver_client.dump_profile_debug(profile_name), timeout=10
        )
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
