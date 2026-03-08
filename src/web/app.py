"""Flask application factory for NotSliver."""

import re
import time
import logging
from markupsafe import Markup, escape
from flask import Flask
from flask_cors import CORS

from ..core.async_bridge import start_async_loop, submit_async_wait
from ..core import sliver_client
from ..core.database import init_db, get_active_engagement, get_all_engagements, get_username_map

logger = logging.getLogger(__name__)


# --- Jinja2 Template Filters ---

def nanos_to_human(nanos):
    """Convert nanoseconds (int64) to human-readable duration like '60s' or '5m 30s'."""
    if not nanos:
        return "0s"
    try:
        nanos = int(nanos)
    except (TypeError, ValueError):
        return str(nanos)
    total_seconds = nanos // 1_000_000_000
    if total_seconds <= 0:
        return "<1s"
    days = total_seconds // 86400
    hours = (total_seconds % 86400) // 3600
    minutes = (total_seconds % 3600) // 60
    seconds = total_seconds % 60
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if seconds or not parts:
        parts.append(f"{seconds}s")
    return " ".join(parts)


def nanos_ts_ago(value):
    """Convert a Unix timestamp to a relative 'X ago' / 'in X' string.

    Auto-detects seconds vs nanoseconds: Sliver uses seconds for
    LastCheckin/NextCheckin but nanoseconds for Interval/Jitter.
    """
    if not value:
        return "never"
    try:
        value = int(value)
    except (TypeError, ValueError):
        return str(value)
    # If value > 1e12 it's likely nanoseconds, otherwise seconds
    ts_seconds = value // 1_000_000_000 if value > 1e12 else value
    if ts_seconds <= 0:
        return "never"
    delta = time.time() - ts_seconds
    if abs(delta) < 1:
        return "just now"
    future = delta < 0
    delta = abs(delta)
    if delta < 60:
        label = f"{int(delta)}s"
    elif delta < 3600:
        label = f"{int(delta // 60)}m {int(delta % 60)}s"
    elif delta < 86400:
        label = f"{int(delta // 3600)}h {int((delta % 3600) // 60)}m"
    else:
        label = f"{int(delta // 86400)}d {int((delta % 86400) // 3600)}h"
    return f"in {label}" if future else f"{label} ago"


def beacon_is_missed(beacon):
    """Determine if a beacon has missed its check-in window.

    A beacon is considered 'missed' (effectively dead) when the time since
    its last check-in exceeds (Interval + Jitter) * 2.  The *2 multiplier
    provides a grace period of one full interval+jitter cycle.

    Interval and Jitter are in nanoseconds.  LastCheckin is a Unix timestamp
    (seconds or nanoseconds, auto-detected).
    """
    try:
        last_checkin = int(beacon.LastCheckin or 0)
        interval_ns = int(beacon.Interval or 0)
        jitter_ns = int(beacon.Jitter or 0)

        if last_checkin <= 0 or interval_ns <= 0:
            return False

        # Auto-detect seconds vs nanoseconds for LastCheckin
        ts_seconds = last_checkin // 1_000_000_000 if last_checkin > 1e12 else last_checkin
        max_delay_seconds = (interval_ns + jitter_ns) / 1_000_000_000 * 2

        elapsed = time.time() - ts_seconds
        return elapsed > max_delay_seconds
    except (TypeError, ValueError, AttributeError):
        return False


# ANSI SGR code -> CSS class mapping (Catppuccin Mocha)
_ANSI_CLASS_MAP = {
    "0": None,        # reset
    "1": "ansi-bold",
    "30": "ansi-black",
    "31": "ansi-red",
    "32": "ansi-green",
    "33": "ansi-yellow",
    "34": "ansi-blue",
    "35": "ansi-mauve",
    "36": "ansi-teal",
    "37": "ansi-text",
    "90": "ansi-overlay",
    "91": "ansi-red",
    "92": "ansi-green",
    "93": "ansi-yellow",
    "94": "ansi-sky",
    "95": "ansi-pink",
    "96": "ansi-teal",
    "97": "ansi-text",
}

_ANSI_RE = re.compile(r"\x1b\[([0-9;]*)m")


def ansi_to_html(text):
    """Convert ANSI escape codes to <span> elements with Catppuccin CSS classes."""
    if not text:
        return Markup("")
    text = str(escape(text))
    open_spans = 0

    def _replace(match):
        nonlocal open_spans
        codes = match.group(1).split(";") if match.group(1) else ["0"]
        result = ""
        for code in codes:
            code = code.strip()
            if code == "0" or code == "":
                result += "</span>" * open_spans
                open_spans = 0
            else:
                css_class = _ANSI_CLASS_MAP.get(code)
                if css_class:
                    result += f'<span class="{css_class}">'
                    open_spans += 1
        return result

    result = _ANSI_RE.sub(_replace, text)
    result += "</span>" * open_spans
    return Markup(result)


def highlight_text(html_content, substring, css_class):
    """Wrap occurrences of substring in a <span> with the given class.

    Operates on already-escaped Markup content. The substring is escaped
    before matching so it finds the text in the HTML-safe version.
    """
    if not html_content or not substring:
        return html_content
    safe_sub = str(escape(substring))
    replacement = f'<span class="{escape(css_class)}">{safe_sub}</span>'
    return Markup(str(html_content).replace(safe_sub, replacement))


def _seed_yaml_config(app_cfg: dict) -> None:
    """Seed YAML-sourced config values into the database.

    Called once at startup so that values from ~/.config/NotSliver/config.yaml
    are available to the web UI and operations without requiring the user to
    re-enter them through the settings page.
    """
    from ..core.database import execute_write

    yaml_keys = {
        "YAML_C2_IP": "c2_ip",
        "SLIVER_CONFIG_PATH": "sliver_config_path",
    }
    for app_key, db_key in yaml_keys.items():
        value = app_cfg.get(app_key, "")
        if value:
            execute_write(
                "INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)",
                (db_key, value),
            )


def create_app(config_dict: dict = None) -> Flask:
    app = Flask(
        __name__,
        static_folder="static",
        template_folder="templates",
    )

    app.config.update(config_dict or {})
    CORS(app)

    # Register Jinja2 template filters
    app.jinja_env.filters["nanos_to_human"] = nanos_to_human
    app.jinja_env.filters["nanos_ts_ago"] = nanos_ts_ago
    app.jinja_env.filters["ansi_to_html"] = ansi_to_html
    app.jinja_env.filters["highlight_text"] = highlight_text
    app.jinja_env.filters["beacon_is_missed"] = beacon_is_missed

    # Initialize database
    init_db(app.config.get("DATABASE_PATH", "data/notsliver.db"))

    # Seed YAML config values into DB (YAML is source of truth for these keys)
    _seed_yaml_config(app.config)

    # Inject engagement context and username map into all templates
    @app.context_processor
    def inject_global_context():
        return {
            "active_engagement": get_active_engagement(),
            "all_engagements": get_all_engagements(),
            "username_map": get_username_map(),
        }

    # Start async background loop
    start_async_loop()

    # Register blueprints
    from .routes.dashboard import bp as dashboard_bp
    from .routes.sessions import bp as sessions_bp
    from .routes.beacons import bp as beacons_bp
    from .routes.listeners import bp as listeners_bp
    from .routes.profiles import bp as profiles_bp
    from .routes.operations import bp as operations_bp
    from .routes.results import bp as results_bp
    from .routes.armory import bp as armory_bp
    from .routes.settings import bp as settings_bp
    from .routes.api import bp as api_bp
    from .routes.engagements import bp as engagements_bp

    app.register_blueprint(dashboard_bp, url_prefix="/dashboard")
    app.register_blueprint(engagements_bp, url_prefix="/engagements")
    app.register_blueprint(sessions_bp, url_prefix="/sessions")
    app.register_blueprint(beacons_bp, url_prefix="/beacons")
    app.register_blueprint(listeners_bp, url_prefix="/listeners")
    app.register_blueprint(profiles_bp, url_prefix="/profiles")
    app.register_blueprint(operations_bp, url_prefix="/operations")
    app.register_blueprint(results_bp, url_prefix="/results")
    app.register_blueprint(armory_bp, url_prefix="/armory")
    app.register_blueprint(settings_bp, url_prefix="/settings")
    app.register_blueprint(api_bp, url_prefix="/api")

    # Seed default action templates
    from ..operations.seed_actions import seed_default_actions
    try:
        seed_default_actions()
    except Exception as e:
        logger.warning(f"Failed to seed action templates: {e}")

    # Sync armory packages database and seed default scripts
    from ..operations.armory import sync_armory_packages, seed_default_scripts
    try:
        submit_async_wait(sync_armory_packages(), timeout=5)
    except Exception:
        pass
    try:
        seed_default_scripts()
    except Exception as e:
        logger.warning(f"Failed to seed default scripts: {e}")

    # Update ParsingPeas parser if newer version available
    from ..operations.peas_updater import update_peas_parser
    try:
        update_peas_parser()
    except Exception as e:
        logger.warning(f"Failed to update ParsingPeas parser: {e}")

    # Root URL redirects to engagements
    @app.route("/")
    def root_redirect():
        from flask import redirect, url_for
        return redirect(url_for("engagements.index"))

    # Auto-connect to Sliver if config path is set (CLI/env or last-used from DB)
    config_path = app.config.get("SLIVER_CONFIG_PATH")
    if not config_path:
        try:
            from .routes.settings import _get_stored_config_path
            config_path = _get_stored_config_path()
        except Exception:
            pass
    if config_path:
        try:
            result = submit_async_wait(sliver_client.connect(config_path), timeout=10)
            if result:
                logger.info(f"Auto-connected to Sliver server using {config_path}")
                # Start background loot sync
                from ..core.loot_sync import start_loot_sync
                start_loot_sync()
            else:
                logger.warning("Auto-connect to Sliver failed")
        except Exception as e:
            logger.warning(f"Auto-connect to Sliver failed: {e}")

    return app
