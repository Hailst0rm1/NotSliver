"""Profiles routes: list, create (CLI-style), and delete implant profiles."""

from flask import Blueprint, render_template, redirect, url_for, flash, request

from ...core.async_bridge import submit_async_wait
from ...core import sliver_client

bp = Blueprint("profiles", __name__)


@bp.route("/")
def index():
    profiles = []
    try:
        profiles = submit_async_wait(sliver_client.get_profiles(), timeout=10)
    except Exception as e:
        flash(f"Failed to fetch profiles: {e}", "error")
    return render_template("profiles/list.html", profiles=profiles)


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
