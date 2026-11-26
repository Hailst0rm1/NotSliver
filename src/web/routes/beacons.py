"""Beacons routes: list, detail, kill, enrich, reconfigure."""

import logging
from flask import Blueprint, render_template, redirect, url_for, flash, request

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client
from ...core.database import get_db, execute_write

logger = logging.getLogger(__name__)

bp = Blueprint("beacons", __name__)


def _get_priv_level(beacon_id):
    """Get stored privilege level from DB."""
    try:
        db = get_db()
        row = db.execute("SELECT priv_level FROM beacons WHERE id = ?", (beacon_id,)).fetchone()
        return row["priv_level"] if row else None
    except Exception:
        return None


@bp.route("/")
def list_beacons():
    beacons = []
    try:
        beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
    except Exception:
        flash("Failed to fetch beacons", "error")
    return render_template("beacons/list.html", beacons=beacons)


@bp.route("/<beacon_id>")
def detail(beacon_id: str):
    target = None
    try:
        beacons = submit_async_wait(sliver_client.list_beacons(), timeout=10)
        for b in beacons:
            if b.ID == beacon_id:
                target = b
                break
    except Exception:
        flash("Failed to fetch beacon details", "error")

    priv_level = _get_priv_level(beacon_id)
    return render_template("beacons/detail.html", beacon=target, beacon_id=beacon_id, priv_level=priv_level)


@bp.route("/<beacon_id>/kill", methods=["POST"])
def kill(beacon_id: str):
    try:
        result = submit_async_wait(sliver_client.kill_beacon(beacon_id), timeout=10)
        if result:
            flash("Beacon killed", "success")
        else:
            flash("Failed to kill beacon", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("dashboard.index"))


@bp.route("/<beacon_id>/interactive", methods=["POST"])
def open_interactive(beacon_id: str):
    try:
        submit_async_wait(sliver_client.open_session(beacon_id), timeout=30)
        flash("Interactive session requested (will open on next check-in)", "success")
    except Exception as e:
        flash(f"Failed to open session: {e}", "error")
    return redirect(url_for("dashboard.index"))


@bp.route("/<beacon_id>/enrich", methods=["POST"])
def enrich(beacon_id: str):
    try:
        priv_level, whoami_output = submit_async_wait(
            sliver_client.detect_privilege_level(beacon_id, "beacon"), timeout=120
        )
        resolved_username = sliver_client.parse_username_from_whoami(whoami_output)
        if resolved_username:
            execute_write(
                "INSERT INTO beacons (id, priv_level, username) VALUES (?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level, "
                "username = COALESCE(NULLIF(excluded.username, ''), beacons.username)",
                (beacon_id, priv_level, resolved_username),
            )
        else:
            execute_write(
                "INSERT INTO beacons (id, priv_level) VALUES (?, ?) "
                "ON CONFLICT(id) DO UPDATE SET priv_level = excluded.priv_level",
                (beacon_id, priv_level),
            )
        flash(f"Privilege level detected: {priv_level}", "success")
    except Exception as e:
        flash(f"Privilege detection failed: {e}", "error")
    return redirect(url_for("beacons.detail", beacon_id=beacon_id))


@bp.route("/<beacon_id>/reconfigure", methods=["POST"])
def reconfigure(beacon_id: str):
    try:
        interval = int(request.form.get("interval", 60))
        jitter = int(request.form.get("jitter", 10))
        reconnect = int(request.form.get("reconnect", 60))

        submit_async_wait(
            sliver_client.reconfigure_beacon(beacon_id, interval, jitter, reconnect),
            timeout=30,
        )
        flash(f"Beacon reconfigured: interval={interval}s, jitter={jitter}s, reconnect={reconnect}s", "success")
    except Exception as e:
        flash(f"Reconfigure failed: {e}", "error")
    return redirect(url_for("beacons.detail", beacon_id=beacon_id))
