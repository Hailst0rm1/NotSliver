"""Application configuration."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent.parent

# Defaults — overridden by set_data_dir()
DATA_DIR = BASE_DIR / "data"
LOOT_DIR = BASE_DIR / "loot"
PAYLOADS_DIR = BASE_DIR / "payloads"
SCRIPTS_DIR = BASE_DIR / "scripts"


EXTENSIONS_DIR = BASE_DIR / "extensions"


def set_data_dir(data_dir: str | Path) -> None:
    """Reconfigure all data paths to use the given root directory."""
    global DATA_DIR, LOOT_DIR, PAYLOADS_DIR, SCRIPTS_DIR, EXTENSIONS_DIR
    root = Path(data_dir).resolve()
    DATA_DIR = root
    LOOT_DIR = root / "loot"
    PAYLOADS_DIR = root / "payloads"
    SCRIPTS_DIR = root / "scripts"
    EXTENSIONS_DIR = root / "extensions"


def set_scripts_dir(scripts_dir: str | Path) -> None:
    """Override the scripts directory independently of data dir."""
    global SCRIPTS_DIR
    SCRIPTS_DIR = Path(scripts_dir).resolve()


class AppConfig:
    SECRET_KEY = os.environ.get("NOTSLIVER_SECRET_KEY", "notsliver-dev-key-change-me")
    DATABASE_PATH = str(DATA_DIR / "notsliver.db")
    SLIVER_CONFIG_PATH = os.environ.get("SLIVER_CONFIG", "")
    HOST = "127.0.0.1"
    PORT = 5000
    DEBUG = False
