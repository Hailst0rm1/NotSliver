"""
NotSliver entry point.

Starts the async background loop, optionally connects to Sliver,
and launches the Flask web server.
"""

import argparse
import logging
import sys
from pathlib import Path

from .core.async_bridge import start_async_loop, submit_async_wait, stop_async_loop
from .core import sliver_client
from .core.config import AppConfig, set_data_dir, set_scripts_dir
from .core import config as cfg
from .web.app import create_app


def _read_stored_config(default_db_path: str, key: str) -> str:
    """Read a stored config value from the default database, if it exists."""
    import sqlite3
    db_path = Path(default_db_path)
    if not db_path.exists():
        return ""
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT value FROM config WHERE key=?", (key,)).fetchone()
        result = row["value"] if row else ""
        conn.close()
        return result
    except Exception:
        return ""


def main():
    parser = argparse.ArgumentParser(description="NotSliver - Sliver C2 Operator Tool")
    parser.add_argument("--config", "-c", type=str, help="Sliver operator config file path")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Flask bind host")
    parser.add_argument("--port", type=int, default=5000, help="Flask bind port")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--data-dir", "-d", type=str, help="Root directory for all NotSliver data (db, loot, payloads, scripts)")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Configure data directory (must happen before anything touches paths)
    default_db = str(cfg.DATA_DIR / "notsliver.db")
    if args.data_dir:
        set_data_dir(args.data_dir)
    else:
        stored_dir = _read_stored_config(default_db, "data_dir")
        if stored_dir:
            set_data_dir(stored_dir)

    # Override scripts directory if configured separately
    # Re-read from the actual DB path (may have changed after set_data_dir)
    actual_db = str(cfg.DATA_DIR / "notsliver.db")
    stored_scripts = _read_stored_config(actual_db, "scripts_dir")
    if stored_scripts:
        set_scripts_dir(stored_scripts)

    # Create all required directories
    cfg.DATA_DIR.mkdir(parents=True, exist_ok=True)
    cfg.LOOT_DIR.mkdir(parents=True, exist_ok=True)
    cfg.PAYLOADS_DIR.mkdir(parents=True, exist_ok=True)
    cfg.SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)

    db_path = str(cfg.DATA_DIR / "notsliver.db")

    app_config = {
        "SECRET_KEY": AppConfig.SECRET_KEY,
        "SLIVER_CONFIG_PATH": args.config or AppConfig.SLIVER_CONFIG_PATH,
        "DATABASE_PATH": db_path,
    }

    app = create_app(app_config)

    try:
        app.run(host=args.host, port=args.port, debug=args.debug, use_reloader=False)
    except KeyboardInterrupt:
        print("\nShutting down NotSliver...")
    finally:
        stop_async_loop()

    return 0


if __name__ == "__main__":
    sys.exit(main())
