"""Settings routes: configuration management."""

from flask import Blueprint, render_template, request, redirect, url_for, flash

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client
from ...core.database import get_db, execute_write
from ...core import config as app_config

bp = Blueprint("settings", __name__)


def _get_stored_config_path() -> str:
    """Read last-used Sliver config path from DB."""
    try:
        db = get_db()
        row = db.execute("SELECT value FROM config WHERE key='sliver_config_path'").fetchone()
        return row["value"] if row else ""
    except Exception:
        return ""


@bp.route("/")
def index():
    connected = False
    version = None

    try:
        connected = submit_async_wait(sliver_client.is_connected(), timeout=5)
        if connected:
            version = submit_async_wait(sliver_client.get_version(), timeout=5)
    except Exception:
        pass

    db = get_db()
    config_row = db.execute("SELECT value FROM config WHERE key='sliver_config_path'").fetchone()
    config_path = config_row["value"] if config_row else ""

    # Read stored data_dir preference (for display; actual dir is set at startup)
    data_dir_row = db.execute("SELECT value FROM config WHERE key='data_dir'").fetchone()
    stored_data_dir = data_dir_row["value"] if data_dir_row else ""

    return render_template(
        "settings/index.html",
        connected=connected,
        version=version,
        config_path=config_path,
        data_dir=str(app_config.DATA_DIR),
        loot_dir=str(app_config.LOOT_DIR),
        payloads_dir=str(app_config.PAYLOADS_DIR),
        scripts_dir=str(app_config.SCRIPTS_DIR),
        stored_data_dir=stored_data_dir,
    )


@bp.route("/connect", methods=["POST"])
def connect():
    config_path = request.form.get("config_path", "").strip()
    if not config_path:
        flash("Config path is required", "error")
        return redirect(url_for("settings.index"))

    execute_write(
        "INSERT OR REPLACE INTO config (key, value) VALUES ('sliver_config_path', ?)",
        (config_path,),
    )

    try:
        result = submit_async_wait(sliver_client.connect(config_path), timeout=15)
        if result:
            flash("Connected to Sliver server", "success")
        else:
            flash("Failed to connect to Sliver server", "error")
    except Exception as e:
        flash(f"Connection error: {e}", "error")

    return redirect(url_for("settings.index"))


@bp.route("/disconnect", methods=["POST"])
def disconnect():
    try:
        submit_async_wait(sliver_client.disconnect(), timeout=5)
        flash("Disconnected from Sliver server", "success")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("settings.index"))


@bp.route("/data-dir", methods=["POST"])
def set_data_dir():
    data_dir = request.form.get("data_dir", "").strip()
    if not data_dir:
        flash("Data directory path is required", "error")
        return redirect(url_for("settings.index"))

    execute_write(
        "INSERT OR REPLACE INTO config (key, value) VALUES ('data_dir', ?)",
        (data_dir,),
    )
    flash(f"Data directory set to: {data_dir} (restart required to take effect)", "success")
    return redirect(url_for("settings.index"))


@bp.route("/scripts-dir", methods=["POST"])
def set_scripts_dir():
    scripts_dir = request.form.get("scripts_dir", "").strip()
    if not scripts_dir:
        flash("Scripts directory path is required", "error")
        return redirect(url_for("settings.index"))

    execute_write(
        "INSERT OR REPLACE INTO config (key, value) VALUES ('scripts_dir', ?)",
        (scripts_dir,),
    )
    flash(f"Scripts directory set to: {scripts_dir} (restart required to take effect)", "success")
    return redirect(url_for("settings.index"))
