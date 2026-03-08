"""Sessions routes: list, detail, kill, enrich."""

from flask import Blueprint, render_template, redirect, url_for, flash

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client
from ...core.database import get_db, execute_write

bp = Blueprint("sessions", __name__)


def _get_priv_level(session_id):
    """Get stored privilege level from DB."""
    try:
        db = get_db()
        row = db.execute("SELECT priv_level FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return row["priv_level"] if row else None
    except Exception:
        return None


@bp.route("/")
def list_sessions():
    sessions = []
    try:
        sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
    except Exception:
        flash("Failed to fetch sessions", "error")
    return render_template("sessions/list.html", sessions=sessions)


@bp.route("/<session_id>")
def detail(session_id: str):
    target = None
    try:
        sessions = submit_async_wait(sliver_client.list_sessions(), timeout=10)
        for s in sessions:
            if s.ID == session_id:
                target = s
                break
    except Exception:
        flash("Failed to fetch session details", "error")

    priv_level = _get_priv_level(session_id)
    return render_template("sessions/detail.html", session=target, session_id=session_id, priv_level=priv_level)


@bp.route("/<session_id>/kill", methods=["POST"])
def kill(session_id: str):
    try:
        result = submit_async_wait(sliver_client.kill_session(session_id), timeout=10)
        if result:
            flash("Session killed", "success")
        else:
            flash("Failed to kill session", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("dashboard.index"))


@bp.route("/<session_id>/enrich", methods=["POST"])
def enrich(session_id: str):
    try:
        priv_level, whoami_output = submit_async_wait(
            sliver_client.detect_privilege_level(session_id, "session"), timeout=30
        )
        resolved_username = sliver_client.parse_username_from_whoami(whoami_output)
        if resolved_username:
            execute_write(
                "INSERT INTO sessions (id, priv_level, username) VALUES (?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level, "
                "username = COALESCE(NULLIF(excluded.username, ''), sessions.username)",
                (session_id, priv_level, resolved_username),
            )
        else:
            execute_write(
                "INSERT INTO sessions (id, priv_level) VALUES (?, ?) "
                "ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level",
                (session_id, priv_level),
            )
        flash(f"Privilege level detected: {priv_level}", "success")
    except Exception as e:
        flash(f"Privilege detection failed: {e}", "error")
    return redirect(url_for("sessions.detail", session_id=session_id))
