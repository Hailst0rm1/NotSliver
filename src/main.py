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
from .core.config import AppConfig, set_data_dir, set_scripts_dir, set_enumeration_dir
from .core import config as cfg
from .core.config_file import load_config as load_yaml_config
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
    parser.add_argument("--host", type=str, default="0.0.0.0", help="Flask bind host")
    parser.add_argument("--port", type=int, default=5000, help="Flask bind port")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--data-dir", "-d", type=str, help="Root directory for all NotSliver data (db, loot, payloads, scripts)")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Load persistent config from ~/.config/NotSliver/config.yaml
    yaml_cfg = load_yaml_config()

    # Configure data directory: CLI > YAML > DB > default
    default_db = str(cfg.DATA_DIR / "notsliver.db")
    if args.data_dir:
        set_data_dir(args.data_dir)
    elif yaml_cfg.get("data_dir"):
        set_data_dir(yaml_cfg["data_dir"])
    else:
        stored_dir = _read_stored_config(default_db, "data_dir")
        if stored_dir:
            set_data_dir(stored_dir)

    # Override scripts directory: YAML > DB > default (follows data_dir)
    actual_db = str(cfg.DATA_DIR / "notsliver.db")
    if yaml_cfg.get("scripts_dir"):
        set_scripts_dir(yaml_cfg["scripts_dir"])
    else:
        stored_scripts = _read_stored_config(actual_db, "scripts_dir")
        if stored_scripts:
            set_scripts_dir(stored_scripts)

    # Override enumeration directory: YAML > DB > default (follows data_dir)
    if yaml_cfg.get("enumeration_dir"):
        set_enumeration_dir(yaml_cfg["enumeration_dir"])
    else:
        stored_enum = _read_stored_config(actual_db, "enumeration_dir")
        if stored_enum:
            set_enumeration_dir(stored_enum)

    # Create all required directories
    cfg.DATA_DIR.mkdir(parents=True, exist_ok=True)
    cfg.LOOT_DIR.mkdir(parents=True, exist_ok=True)
    cfg.PAYLOADS_DIR.mkdir(parents=True, exist_ok=True)
    cfg.SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    cfg.EXTENSIONS_DIR.mkdir(parents=True, exist_ok=True)
    cfg.ENUMERATION_DIR.mkdir(parents=True, exist_ok=True)

    db_path = str(cfg.DATA_DIR / "notsliver.db")

    # Sliver config path: CLI > env > YAML
    sliver_config_path = args.config or AppConfig.SLIVER_CONFIG_PATH or yaml_cfg.get("sliver_config_path", "")

    app_config = {
        "SECRET_KEY": AppConfig.SECRET_KEY,
        "SLIVER_CONFIG_PATH": sliver_config_path,
        "DATABASE_PATH": db_path,
        "YAML_C2_IP": yaml_cfg.get("c2_ip", ""),
    }

    app = create_app(app_config)

    try:
        app.run(host=args.host, port=args.port, debug=args.debug, use_reloader=False, threaded=True)
    except KeyboardInterrupt:
        print("\nShutting down NotSliver...")
    finally:
        stop_async_loop()

    return 0


if __name__ == "__main__":
    sys.exit(main())
