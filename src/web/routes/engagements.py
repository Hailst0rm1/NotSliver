"""Engagements routes: workspace management, variables, credentials, hostnames, enumeration."""

import json
import logging
import subprocess
import time
import uuid
from pathlib import Path

from flask import (
    Blueprint, render_template, request, redirect, url_for, flash, Response, abort,
)

from ...core.database import (
    get_db, execute_write, execute_write_many,
    get_all_engagements, get_active_engagement_id,
    set_active_engagement, get_engagement,
    set_engagement_variable,
)
from ...core import task_manager
from ...core import config as cfg

logger = logging.getLogger(__name__)

# In-memory sudo password cache (single-user local tool)
_sudo_cache = {"password": None, "expires": 0}
_SUDO_CACHE_TTL = 900  # 15 minutes


def _cache_sudo_password(password):
    _sudo_cache["password"] = password
    _sudo_cache["expires"] = time.monotonic() + _SUDO_CACHE_TTL


def _get_cached_sudo_password():
    if _sudo_cache["password"] and time.monotonic() < _sudo_cache["expires"]:
        return _sudo_cache["password"]
    _sudo_cache["password"] = None
    return None

bp = Blueprint("engagements", __name__)

VARIABLE_NAMES = [
    "OUTDIR", "C2", "TARGET", "TARGETS", "CIDR", "DC",
    "ADCS_HOST", "DOMAIN", "USER", "PASSWORD", "NT_HASH",
    "AES_KEY", "KRB5_CONFIG",
]

# Fixed path where engagement variables are synced as a sourceable shell file
ENV_FILE_PATH = Path.home() / ".config" / "NotSliver" / "engagement.env"


def _sync_env_file(engagement_id):
    """Write all engagement variables to the fixed env file."""
    try:
        db = get_db()
        engagement = get_engagement(engagement_id)
        rows = db.execute(
            "SELECT name, value FROM engagement_variables WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()

        lines = [f"# NotSliver engagement: {engagement['name'] if engagement else engagement_id}"]
        for row in rows:
            if row["value"]:
                safe_value = row["value"].replace("'", "'\\''")
                lines.append(f"export {row['name']}='{safe_value}'")

        ENV_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)
        ENV_FILE_PATH.write_text("\n".join(lines) + "\n")
    except Exception as e:
        logger.warning("Failed to sync env file: %s", e)


# --- Index & CRUD ---

@bp.route("/")
def index():
    engagements = get_all_engagements()
    active_id = get_active_engagement_id()
    return render_template(
        "engagements/index.html",
        engagements=engagements,
        active_id=active_id,
    )


@bp.route("/create", methods=["POST"])
def create():
    name = request.form.get("name", "").strip()
    if not name:
        flash("Engagement name is required", "error")
        return redirect(url_for("engagements.index"))

    engagement_id = str(uuid.uuid4())
    try:
        execute_write(
            "INSERT INTO engagements (id, name) VALUES (?, ?)",
            (engagement_id, name),
        )
        # Initialize OUTDIR to ENUMERATION_DIR/<engagement-name>
        from ...core.config import ENUMERATION_DIR
        safe_name = "".join(c if c.isalnum() or c in "-_ " else "_" for c in name).strip()
        if safe_name:
            default_outdir = str(ENUMERATION_DIR / safe_name)
            set_engagement_variable(engagement_id, "OUTDIR", default_outdir)
        set_active_engagement(engagement_id)
        flash(f"Engagement '{name}' created and activated", "success")
    except Exception as e:
        flash(f"Failed to create engagement: {e}", "error")

    return redirect(url_for("engagements.index"))


@bp.route("/<engagement_id>/activate", methods=["POST"])
def activate(engagement_id):
    engagement = get_engagement(engagement_id)
    if not engagement:
        flash("Engagement not found", "error")
        return redirect(url_for("engagements.index"))

    set_active_engagement(engagement_id)
    flash(f"Switched to '{engagement['name']}'", "success")

    next_url = request.form.get("next") or request.referrer or url_for("engagements.index")
    return redirect(next_url)


@bp.route("/<engagement_id>/delete", methods=["POST"])
def delete(engagement_id):
    engagement = get_engagement(engagement_id)
    if not engagement:
        flash("Engagement not found", "error")
        return redirect(url_for("engagements.index"))

    if get_active_engagement_id() == engagement_id:
        set_active_engagement(None)

    execute_write_many([
        ("DELETE FROM engagement_variables WHERE engagement_id = ?", (engagement_id,)),
        ("DELETE FROM engagement_credentials WHERE engagement_id = ?", (engagement_id,)),
        ("DELETE FROM engagement_hostnames WHERE engagement_id = ?", (engagement_id,)),
        ("DELETE FROM enumeration_scans WHERE engagement_id = ?", (engagement_id,)),
        ("DELETE FROM engagements WHERE id = ?", (engagement_id,)),
    ])
    flash(f"Engagement '{engagement['name']}' deleted", "success")
    return redirect(url_for("engagements.index"))


# --- Detail Page ---

@bp.route("/<engagement_id>")
def detail(engagement_id):
    engagement = get_engagement(engagement_id)
    if not engagement:
        flash("Engagement not found", "error")
        return redirect(url_for("engagements.index"))

    tab = request.args.get("tab", "variables")
    db = get_db()

    # Variables
    vars_rows = db.execute(
        "SELECT name, value FROM engagement_variables WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    variables = {row["name"]: row["value"] for row in vars_rows}

    # Credentials
    credentials = [dict(r) for r in db.execute(
        "SELECT * FROM engagement_credentials WHERE engagement_id = ? ORDER BY set_name",
        (engagement_id,),
    ).fetchall()]

    # Hostnames
    hostnames = [dict(r) for r in db.execute(
        "SELECT * FROM engagement_hostnames WHERE engagement_id = ? ORDER BY ip_address",
        (engagement_id,),
    ).fetchall()]

    # Scans
    scans = [dict(r) for r in db.execute(
        "SELECT es.*, o.status as op_status FROM enumeration_scans es "
        "JOIN operations o ON es.operation_id = o.id "
        "WHERE es.engagement_id = ? ORDER BY es.created_at DESC",
        (engagement_id,),
    ).fetchall()]

    # Parse parameters JSON for each scan
    for scan in scans:
        try:
            scan["parsed_params"] = json.loads(scan.get("parameters", "{}") or "{}")
        except (json.JSONDecodeError, TypeError):
            scan["parsed_params"] = {}

    # Parse last scan params for form prefill
    last_scan_params = scans[0]["parsed_params"] if scans else {}

    # Check if hostnames are synced to /etc/hosts
    etc_hosts_synced = _check_etc_hosts_synced(engagement_id) if hostnames else None

    return render_template(
        "engagements/detail.html",
        engagement=engagement,
        tab=tab,
        variable_names=VARIABLE_NAMES,
        variables=variables,
        credentials=credentials,
        hostnames=hostnames,
        scans=scans,
        last_scan_params=last_scan_params,
        env_file_path=str(ENV_FILE_PATH),
        etc_hosts_synced=etc_hosts_synced,
    )


# --- Variables ---

@bp.route("/<engagement_id>/variables/save", methods=["POST"])
def save_variables(engagement_id):
    engagement = get_engagement(engagement_id)
    if not engagement:
        abort(404)

    queries = []
    # Save predefined variables
    for var_name in VARIABLE_NAMES:
        value = request.form.get(f"var_{var_name}", "").strip()
        queries.append((
            "INSERT OR REPLACE INTO engagement_variables (engagement_id, name, value, updated_at) "
            "VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
            (engagement_id, var_name, value),
        ))

    # Save custom variables
    custom_names = request.form.getlist("custom_name[]")
    custom_values = request.form.getlist("custom_value[]")
    # First, delete all non-predefined variables so removed ones disappear
    queries.append((
        "DELETE FROM engagement_variables WHERE engagement_id = ? AND name NOT IN ({})".format(
            ",".join("?" for _ in VARIABLE_NAMES)
        ),
        (engagement_id, *VARIABLE_NAMES),
    ))
    for name, value in zip(custom_names, custom_values):
        name = name.strip()
        value = value.strip()
        if name and name not in VARIABLE_NAMES:
            queries.append((
                "INSERT OR REPLACE INTO engagement_variables (engagement_id, name, value, updated_at) "
                "VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
                (engagement_id, name, value),
            ))

    execute_write_many(queries)
    _sync_env_file(engagement_id)
    flash("Variables saved", "success")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))


# --- Credentials ---

@bp.route("/<engagement_id>/credentials/add", methods=["POST"])
def add_credential(engagement_id):
    set_name = request.form.get("set_name", "").strip()
    if not set_name:
        flash("Credential set name is required", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))

    execute_write(
        "INSERT OR REPLACE INTO engagement_credentials "
        "(engagement_id, set_name, username, password, nt_hash, aes_key, target) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (engagement_id, set_name,
         request.form.get("username", "").strip(),
         request.form.get("password", "").strip(),
         request.form.get("nt_hash", "").strip(),
         request.form.get("aes_key", "").strip(),
         request.form.get("target", "").strip()),
    )
    flash(f"Credential set '{set_name}' saved", "success")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))


@bp.route("/<engagement_id>/credentials/<int:cred_id>/delete", methods=["POST"])
def delete_credential(engagement_id, cred_id):
    execute_write(
        "DELETE FROM engagement_credentials WHERE id = ? AND engagement_id = ?",
        (cred_id, engagement_id),
    )
    flash("Credential set deleted", "success")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))


@bp.route("/<engagement_id>/credentials/<int:cred_id>/edit", methods=["POST"])
def edit_credential(engagement_id, cred_id):
    set_name = request.form.get("set_name", "").strip()
    if not set_name:
        flash("Credential set name is required", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))

    execute_write(
        "UPDATE engagement_credentials SET set_name=?, username=?, password=?, nt_hash=?, aes_key=?, target=? "
        "WHERE id=? AND engagement_id=?",
        (set_name,
         request.form.get("username", "").strip(),
         request.form.get("password", "").strip(),
         request.form.get("nt_hash", "").strip(),
         request.form.get("aes_key", "").strip(),
         request.form.get("target", "").strip(),
         cred_id, engagement_id),
    )
    flash(f"Credential set '{set_name}' updated", "success")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))


@bp.route("/<engagement_id>/credentials/<int:cred_id>/load", methods=["POST"])
def load_credential(engagement_id, cred_id):
    db = get_db()
    cred = db.execute(
        "SELECT * FROM engagement_credentials WHERE id = ? AND engagement_id = ?",
        (cred_id, engagement_id),
    ).fetchone()
    if not cred:
        flash("Credential set not found", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))

    mapping = {
        "USER": cred["username"],
        "PASSWORD": cred["password"],
        "NT_HASH": cred["nt_hash"],
        "AES_KEY": cred["aes_key"],
    }
    if cred["target"]:
        mapping["TARGET"] = cred["target"]

    queries = []
    for name, value in mapping.items():
        queries.append((
            "INSERT OR REPLACE INTO engagement_variables (engagement_id, name, value, updated_at) "
            "VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
            (engagement_id, name, value),
        ))
    execute_write_many(queries)
    _sync_env_file(engagement_id)
    flash(f"Loaded credential set '{cred['set_name']}' into variables", "success")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="variables"))


@bp.route("/<engagement_id>/env")
def export_env(engagement_id):
    db = get_db()
    engagement = get_engagement(engagement_id)
    if not engagement:
        abort(404)

    rows = db.execute(
        "SELECT name, value FROM engagement_variables WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()

    lines = [f"# NotSliver engagement: {engagement['name']}"]
    for row in rows:
        if row["value"]:
            safe_value = row["value"].replace("'", "'\\''")
            lines.append(f"export {row['name']}='{safe_value}'")

    content = "\n".join(lines) + "\n"
    return Response(content, mimetype="text/plain",
                    headers={"Content-Disposition": f"attachment; filename=engagement_{engagement_id[:8]}.env"})


@bp.route("/<engagement_id>/credentials/export")
def export_credentials(engagement_id):
    db = get_db()
    creds = db.execute(
        "SELECT * FROM engagement_credentials WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()

    export_type = request.args.get("type", "users")
    if export_type == "users":
        content = "\n".join(r["username"] for r in creds if r["username"]) + "\n"
        filename = "users.txt"
    elif export_type == "passwords":
        content = "\n".join(r["password"] for r in creds if r["password"]) + "\n"
        filename = "passwords.txt"
    else:
        lines = []
        for r in creds:
            lines.append(f"{r['set_name']}|{r['username']}|{r['password']}|{r['nt_hash']}|{r['aes_key']}|{r['target']}")
        content = "\n".join(lines) + "\n"
        filename = "credentials.txt"

    return Response(content, mimetype="text/plain",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


# --- Hostnames ---

def _build_hosts_script(engagement_id):
    """Build a shell script that updates /etc/hosts with engagement hostnames.

    Uses the same approach as ipmap.sh: sed to remove old # ipmap lines,
    then append new ones. On NixOS, sed -i breaks the symlink and creates
    a regular file, which is the desired behavior.

    Returns (script: str, count: int).
    """
    db = get_db()
    hostnames = db.execute(
        "SELECT ip_address, hostname FROM engagement_hostnames WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()

    lines = ['sed -i "/# ipmap$/d" /etc/hosts']
    for row in hostnames:
        ip = row["ip_address"]
        hn = row["hostname"]
        lines.append(f'echo "{ip}    {hn}    # ipmap" >> /etc/hosts')
    return "\n".join(lines) + "\n", len(hostnames)


def _write_etc_hosts(engagement_id, sudo_password=None):
    """Sync engagement hostnames to /etc/hosts via sudo.

    Builds a shell script (sed + echo) and runs it via sudo bash.
    Returns (success: bool, needs_password: bool, message: str).
    """
    script, count = _build_hosts_script(engagement_id)

    if sudo_password:
        result = subprocess.run(
            ["sudo", "-S", "-k", "bash", "-c", script],
            input=(sudo_password + "\n").encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=10,
        )
    else:
        result = subprocess.run(
            ["sudo", "-n", "bash", "-c", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=10,
        )

    if result.returncode == 0:
        return True, False, f"Synced {count} entries to /etc/hosts"

    stderr = result.stderr.decode().strip()
    if sudo_password is None and "password is required" in stderr:
        return False, True, ""
    if sudo_password and ("incorrect password" in stderr.lower() or "Sorry" in stderr):
        return False, False, "Incorrect password"
    return False, False, f"Failed to write /etc/hosts: {stderr}"


def _check_etc_hosts_synced(engagement_id):
    """Check if /etc/hosts exactly matches engagement hostnames.

    Returns True only if:
    - All engagement hostnames are present in /etc/hosts with # ipmap tag
    - No stale # ipmap entries exist in /etc/hosts that aren't in the DB
    """
    try:
        db = get_db()
        hostnames = db.execute(
            "SELECT ip_address, hostname FROM engagement_hostnames WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()

        etc_hosts = Path("/etc/hosts")
        if not etc_hosts.exists():
            return not hostnames  # synced only if nothing to sync

        content = etc_hosts.read_text()

        # Build expected set of ipmap lines
        expected = set()
        for row in hostnames:
            expected.add(f"{row['ip_address']}    {row['hostname']}    # ipmap")

        # Build actual set of ipmap lines from /etc/hosts
        actual = set()
        for line in content.splitlines():
            if line.strip().endswith("# ipmap"):
                actual.add(line.strip())

        return expected == actual
    except Exception:
        return False


def _try_auto_sync_etc_hosts(engagement_id):
    """Attempt /etc/hosts sync using cached password or sudo -n. Returns success bool."""
    try:
        cached_pw = _get_cached_sudo_password()
        ok, _, _ = _write_etc_hosts(engagement_id, cached_pw)
        return ok
    except Exception:
        return False


@bp.route("/<engagement_id>/hostnames/add", methods=["POST"])
def add_hostname(engagement_id):
    ip = request.form.get("ip_address", "").strip()
    hostname = request.form.get("hostname", "").strip()
    info = request.form.get("info", "").strip()
    if not ip or not hostname:
        flash("IP and hostname are required", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="hostnames"))

    try:
        execute_write(
            "INSERT OR REPLACE INTO engagement_hostnames (engagement_id, ip_address, hostname, source, info) "
            "VALUES (?, ?, ?, 'manual', ?)",
            (engagement_id, ip, hostname, info),
        )
        flash(f"Added {ip} -> {hostname}", "success")
        if not _try_auto_sync_etc_hosts(engagement_id):
            flash("Use 'Sync to /etc/hosts' to update with sudo", "info")
    except Exception as e:
        flash(f"Failed to add hostname: {e}", "error")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="hostnames"))


@bp.route("/<engagement_id>/hostnames/<int:host_id>/delete", methods=["POST"])
def delete_hostname(engagement_id, host_id):
    execute_write(
        "DELETE FROM engagement_hostnames WHERE id = ? AND engagement_id = ?",
        (host_id, engagement_id),
    )
    flash("Hostname deleted", "success")
    if not _try_auto_sync_etc_hosts(engagement_id):
        flash("Use 'Sync to /etc/hosts' to update with sudo", "info")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="hostnames"))


@bp.route("/<engagement_id>/hostnames/import", methods=["POST"])
def import_hostnames(engagement_id):
    raw = request.form.get("hosts_text", "")
    source = request.form.get("source", "import")
    count = 0
    queries = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        for hostname in parts[1:]:
            queries.append((
                "INSERT OR IGNORE INTO engagement_hostnames (engagement_id, ip_address, hostname, source) "
                "VALUES (?, ?, ?, ?)",
                (engagement_id, ip, hostname, source),
            ))
            count += 1
    if queries:
        execute_write_many(queries)
    flash(f"Imported {count} hostname entries", "success")
    if not _try_auto_sync_etc_hosts(engagement_id):
        flash("Use 'Sync to /etc/hosts' to update with sudo", "info")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="hostnames"))


@bp.route("/<engagement_id>/hostnames/sync-etc-hosts", methods=["POST"])
def sync_etc_hosts(engagement_id):
    """Sync hostnames to /etc/hosts. Always requires sudo password."""
    sudo_password = request.form.get("sudo_password", "")
    if not sudo_password:
        flash("Sudo password is required to sync /etc/hosts", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="hostnames"))

    ok, _, message = _write_etc_hosts(engagement_id, sudo_password)
    if ok:
        _cache_sudo_password(sudo_password)
        flash(message, "success")
    else:
        flash(message or "Failed to sync /etc/hosts", "error")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="hostnames"))


# --- Enumeration ---

@bp.route("/<engagement_id>/enumeration/start", methods=["POST"])
def start_enumeration(engagement_id):
    from ...operations.enumeration import run_enumeration_scan

    engagement = get_engagement(engagement_id)
    if not engagement:
        flash("Engagement not found", "error")
        return redirect(url_for("engagements.index"))

    scan_type = request.form.get("scan_type", "target")
    targets = request.form.get("targets", "").strip()
    sudo_password = request.form.get("sudo_password", "")

    if not targets:
        flash("Targets are required", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="enumeration"))

    # Pre-populate from engagement variables where form fields are empty
    db = get_db()
    vars_rows = db.execute(
        "SELECT name, value FROM engagement_variables WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    eng_vars = {row["name"]: row["value"] for row in vars_rows}

    params = {
        "engagement_id": engagement_id,
        "scan_type": scan_type,
        "targets": targets,
        "output_dir": request.form.get("output_dir", "").strip() or eng_vars.get("OUTDIR", ""),
        "unprivileged": bool(request.form.get("unprivileged")),
        "tags": request.form.get("tags", "").strip(),
        "domain": request.form.get("domain", "").strip() or eng_vars.get("DOMAIN", ""),
        "username": request.form.get("username", "").strip() or eng_vars.get("USER", ""),
        "password": request.form.get("password", "").strip() or eng_vars.get("PASSWORD", ""),
        "nt_hash": request.form.get("nt_hash", "").strip() or eng_vars.get("NT_HASH", ""),
        "extra_args": request.form.get("extra_args", "").strip(),
        "sudo_password": sudo_password,  # passed to runner, not stored in DB
    }

    # Strip sudo_password before create_operation so it's not persisted in the DB
    store_params = {k: v for k, v in params.items() if k != "sudo_password"}
    op_id = task_manager.create_operation("enumeration", "local", store_params)
    task_manager.submit_operation(op_id, run_enumeration_scan, "local", params)

    flash(f"Enumeration scan started ({scan_type})", "success")
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="enumeration"))


@bp.route("/<engagement_id>/enumeration/<scan_id>/stop", methods=["POST"])
def stop_enumeration(engagement_id, scan_id):
    import os
    import signal

    db = get_db()
    scan = db.execute("SELECT * FROM enumeration_scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        flash("Scan not found", "error")
        return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="enumeration"))

    # Try to kill the process (runs as sudo, so use sudo kill)
    pid = scan["pid"]
    if pid:
        try:
            result = subprocess.run(
                ["sudo", "-n", "kill", str(pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=5,
            )
            if result.returncode == 0:
                flash("Scan process terminated", "success")
            else:
                # Fallback to direct kill (may work if sudo cached)
                os.kill(pid, signal.SIGTERM)
                flash("Scan process terminated", "success")
        except ProcessLookupError:
            flash("Process already finished", "info")
        except Exception as e:
            flash(f"Failed to stop: {e}", "error")

    # Also cancel the operation
    task_manager.cancel_operation(scan["operation_id"])

    execute_write(
        "UPDATE enumeration_scans SET status = 'cancelled' WHERE id = ?",
        (scan_id,),
    )
    return redirect(url_for("engagements.detail", engagement_id=engagement_id, tab="enumeration"))
