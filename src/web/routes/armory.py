"""Armory routes: manage extensions/aliases."""

from flask import Blueprint, render_template, redirect, url_for, flash

from ...core.database import get_db
from ...core.async_bridge import submit_async_wait
from ...operations.armory import (
    install_armory_package, install_all_armory_packages, install_bundle,
    ARMORY_BUNDLES,
)

bp = Blueprint("armory", __name__)


@bp.route("/")
def index():
    db = get_db()
    packages = [dict(r) for r in db.execute("SELECT * FROM armory_packages ORDER BY name").fetchall()]

    # Build bundle info with install counts
    bundles = []
    pkg_installed = {p["name"]: p["is_installed"] for p in packages}
    for bname, bpkgs in ARMORY_BUNDLES.items():
        installed_count = sum(1 for p in bpkgs if pkg_installed.get(p))
        bundles.append({
            "name": bname,
            "packages": bpkgs,
            "count": len(bpkgs),
            "installed": installed_count,
        })
    bundles.sort(key=lambda b: b["name"])

    return render_template("armory/index.html", packages=packages, bundles=bundles)


@bp.route("/install-all", methods=["POST"])
def install_all():
    try:
        count = submit_async_wait(install_all_armory_packages(), timeout=120)
        if count:
            flash(f"Installed {count} armory packages", "success")
        else:
            flash("All packages already installed (or not connected)", "info")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("armory.index"))


@bp.route("/install-bundle/<name>", methods=["POST"])
def install_bundle_route(name: str):
    try:
        count = submit_async_wait(install_bundle(name), timeout=120)
        if count:
            flash(f"Bundle '{name}': installed {count} packages", "success")
        else:
            flash(f"Bundle '{name}': all packages already installed (or not connected)", "info")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("armory.index"))


@bp.route("/install/<name>", methods=["POST"])
def install(name: str):
    try:
        result = submit_async_wait(install_armory_package(name), timeout=60)
        if result:
            flash(f"Installed {name}", "success")
        else:
            flash(f"Failed to install {name}", "error")
    except Exception as e:
        flash(f"Error: {e}", "error")
    return redirect(url_for("armory.index"))


