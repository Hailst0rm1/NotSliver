"""Profiles routes: list, create (CLI-style), delete, and command templates."""

from flask import Blueprint, render_template, redirect, url_for, flash, request

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client
from ...core import profile_templates
from ...core.database import get_active_engagement_id, get_engagement_variables

bp = Blueprint("profiles", __name__)


@bp.route("/")
def index():
    profiles = []
    try:
        profiles = submit_async_wait(sliver_client.get_profiles(), timeout=10)
    except Exception as e:
        flash(f"Failed to fetch profiles: {e}", "error")
    templates = profile_templates.load_templates()

    # Pull C2 address from active engagement variables
    c2_ip = ""
    try:
        active_eid = get_active_engagement_id()
        if active_eid:
            eng_vars = get_engagement_variables(active_eid)
            c2_ip = eng_vars.get("C2", "")
    except Exception:
        pass

    return render_template("profiles/list.html", profiles=profiles, templates=templates, c2_ip=c2_ip)


@bp.route("/create", methods=["POST"])
def create():
    command = request.form.get("command", "").strip()
    if not command:
        flash("Command is required", "error")
        return redirect(url_for("profiles.index"))

    try:
        config = sliver_client.parse_profile_command(command)
    except Exception as e:
        flash(f"Failed to parse command: {e}", "error")
        return redirect(url_for("profiles.index"))

    name = config.get("name", "").strip()
    if not name:
        flash("Profile name is required (last positional argument or --name)", "error")
        return redirect(url_for("profiles.index"))

    if not config.get("c2_urls"):
        flash("At least one C2 URL is required (--mtls, --http, --https, --wg, --dns)", "error")
        return redirect(url_for("profiles.index"))

    try:
        result = submit_async_wait(
            sliver_client.save_profile_raw(name, config),
            timeout=15,
        )
        if result:
            flash(f"Profile '{name}' created", "success")
        else:
            flash("Failed to create profile", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")

    return redirect(url_for("profiles.index"))


@bp.route("/<name>/delete", methods=["POST"])
def delete(name: str):
    try:
        result = submit_async_wait(
            sliver_client.delete_profile(name),
            timeout=10,
        )
        if result:
            flash(f"Profile '{name}' deleted", "success")
        else:
            flash("Failed to delete profile", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("profiles.index"))


# --- Command Template routes ---


@bp.route("/templates/save", methods=["POST"])
def save_template():
    """Save a new command template or update an existing one."""
    name = request.form.get("template_name", "").strip()
    command = request.form.get("template_command", "").strip()
    if not name or not command:
        flash("Template name and command are required", "error")
        return redirect(url_for("profiles.index"))
    profile_templates.save_template(name, command)
    flash(f"Template '{name}' saved", "success")
    return redirect(url_for("profiles.index"))


@bp.route("/templates/<path:name>/delete", methods=["POST"])
def delete_template(name: str):
    """Delete a command template by name."""
    if profile_templates.delete_template(name):
        flash(f"Template '{name}' deleted", "success")
    else:
        flash(f"Template '{name}' not found", "error")
    return redirect(url_for("profiles.index"))
