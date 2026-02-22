"""Listeners routes: list, create, kill listeners and pivot listeners."""

from flask import Blueprint, render_template, redirect, url_for, flash, request

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client
from ...core.database import get_db, execute_write

bp = Blueprint("listeners", __name__)


@bp.route("/")
def list_listeners():
    jobs = []
    profiles = []
    sessions = []
    pivots = []
    try:
        jobs = submit_async_wait(sliver_client.list_jobs(), timeout=10)
    except Exception:
        flash("Failed to fetch listeners", "error")
    try:
        profiles = submit_async_wait(sliver_client.list_profiles(), timeout=10)
    except Exception:
        pass
    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
        if connected:
            sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
            pivots = submit_async_wait(sliver_client.list_all_pivot_listeners(), timeout=30)
    except Exception:
        pass

    # Build lookup of listener metadata from DB (type, profile) keyed by job ID
    db = get_db()
    listener_meta = {}
    try:
        rows = db.execute("SELECT id, type, profile FROM listeners WHERE is_active=1").fetchall()
        for row in rows:
            listener_meta[row["id"]] = {"type": row["type"], "profile": row["profile"]}
    except Exception:
        pass

    # Filter to alive sessions only
    alive_sessions = [s for s in sessions if not getattr(s, "IsDead", False)]

    return render_template(
        "listeners/list.html",
        jobs=jobs,
        profiles=profiles,
        listener_meta=listener_meta,
        sessions=alive_sessions,
        pivots=pivots,
    )


@bp.route("/create", methods=["POST"])
def create():
    listener_type = request.form.get("type", "mtls")
    host = request.form.get("host", "0.0.0.0")
    port = int(request.form.get("port", 8888))
    domain = request.form.get("domain", "")

    kwargs = {}
    if listener_type == "dns" and domain:
        kwargs["domains"] = [d.strip() for d in domain.split(",")]

    try:
        result = submit_async_wait(
            sliver_client.start_listener(listener_type, host, port, **kwargs),
            timeout=15,
        )
        if result:
            execute_write(
                "INSERT OR REPLACE INTO listeners (id, type, host, port, domain) VALUES (?, ?, ?, ?, ?)",
                (result["id"], listener_type, host, port, domain),
            )
            flash(f"{listener_type.upper()} listener started on {host}:{port}", "success")
        else:
            flash("Failed to start listener", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")

    return redirect(url_for("listeners.list_listeners"))


@bp.route("/create-stager", methods=["POST"])
def create_stager():
    protocol = request.form.get("protocol", "tcp")
    host = request.form.get("host", "0.0.0.0")
    port = int(request.form.get("port", 8443))
    profile_name = request.form.get("profile", "").strip()

    if not profile_name:
        flash("No profile selected", "error")
        return redirect(url_for("listeners.list_listeners"))

    # Generate implant from profile
    try:
        stage_data = submit_async_wait(
            sliver_client.generate_from_profile(profile_name),
            timeout=360,
        )
    except Exception as e:
        flash(f"Failed to generate implant from profile: {e}", "error")
        return redirect(url_for("listeners.list_listeners"))

    if not stage_data:
        flash(f"Failed to generate implant from profile '{profile_name}'", "error")
        return redirect(url_for("listeners.list_listeners"))

    try:
        result = submit_async_wait(
            sliver_client.start_stage_listener(protocol, host, port, stage_data),
            timeout=15,
        )
        if result:
            execute_write(
                "INSERT OR REPLACE INTO listeners (id, type, host, port, profile) VALUES (?, ?, ?, ?, ?)",
                (result["id"], result["type"], host, port, profile_name),
            )
            flash(f"Stage listener ({protocol.upper()}) started on {host}:{port} with profile '{profile_name}'", "success")
        else:
            flash("Failed to start stage listener", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")

    return redirect(url_for("listeners.list_listeners"))


@bp.route("/<int:job_id>/kill", methods=["POST"])
def kill(job_id: int):
    try:
        result = submit_async_wait(sliver_client.stop_listener(job_id), timeout=10)
        if result:
            execute_write(
                "UPDATE listeners SET is_active=0 WHERE id=?", (job_id,)
            )
            flash("Listener stopped", "success")
        else:
            flash("Failed to stop listener", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("listeners.list_listeners"))


# --- Pivot listener routes ---


@bp.route("/pivots/create", methods=["POST"])
def create_pivot():
    session_id = request.form.get("session_id", "").strip()
    pivot_type = request.form.get("type", "tcp")

    if not session_id:
        flash("No session selected", "error")
        return redirect(url_for("listeners.list_listeners"))

    if pivot_type == "tcp":
        interface = request.form.get("interface", "0.0.0.0").strip()
        port = request.form.get("port", "9898").strip()
        bind_address = f"{interface}:{port}"
    elif pivot_type == "named-pipe":
        pipe_name = request.form.get("pipe_name", "MsFteWds").strip()
        bind_address = pipe_name
    else:
        flash(f"Unknown pivot type: {pivot_type}", "error")
        return redirect(url_for("listeners.list_listeners"))

    try:
        result = submit_async_wait(
            sliver_client.start_pivot_listener(session_id, pivot_type, bind_address),
            timeout=30,
        )
        if result:
            flash(f"Pivot {pivot_type} started: {bind_address} (ID {result['id']})", "success")
        else:
            flash("Failed to start pivot listener", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")

    return redirect(url_for("listeners.list_listeners"))


@bp.route("/pivots/<int:pivot_id>/stop", methods=["POST"])
def stop_pivot(pivot_id: int):
    session_id = request.form.get("session_id", "").strip()
    if not session_id:
        flash("Missing session ID", "error")
        return redirect(url_for("listeners.list_listeners"))

    try:
        result = submit_async_wait(
            sliver_client.stop_pivot_listener(session_id, pivot_id),
            timeout=10,
        )
        if result:
            flash("Pivot listener stopped", "success")
        else:
            flash("Failed to stop pivot listener", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")

    return redirect(url_for("listeners.list_listeners"))
