"""API routes: HTMX polling endpoints returning HTML partials."""

import os
from pathlib import Path

from flask import Blueprint, render_template, make_response, request, jsonify, abort

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client, task_manager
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
    from .dashboard import _get_priv_map, _get_process_map
    sessions = []
    try:
        sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
    except Exception:
        pass
    priv_map = _get_priv_map()
    process_map = _get_process_map()
    return render_template("dashboard/_sessions_table.html", sessions=sessions, priv_map=priv_map, process_map=process_map)


@bp.route("/dashboard/beacons")
def dashboard_beacons():
    from .dashboard import _get_priv_map, _get_process_map
    beacons = []
    try:
        beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        pass
    priv_map = _get_priv_map()
    process_map = _get_process_map()
    return render_template("dashboard/_beacons_table.html", beacons=beacons, priv_map=priv_map, process_map=process_map)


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

        host_entry = {"name": host_dir.name, "type": "host", "children": []}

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
                "proto": m.group(1).lower(),
                "port": int(m.group(2)),
                "children": [],
            }

            # Add files inside the port directory, excluding xml/ subdirs
            try:
                port_items = sorted(port_dir.iterdir(), key=lambda p: p.name.lower())
            except PermissionError:
                port_items = []

            for item in port_items:
                if item.is_dir():
                    continue  # Skip xml/ and any other subdirectories
                try:
                    sz = item.stat().st_size
                except OSError:
                    sz = 0
                if sz == 0:
                    continue
                port_entry["children"].append({
                    "name": item.name,
                    "type": "file",
                    "path": str(item.relative_to(output_dir)),
                    "size": sz,
                })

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
