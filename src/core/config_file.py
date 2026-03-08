"""Persistent YAML configuration file at ~/.config/NotSliver/config.yaml.

Stores host-level settings that survive database resets:
- sliver_config_path: Path to the Sliver operator config file
- data_dir: Root directory for NotSliver data
- scripts_dir: Override for scripts directory
- c2_ip: Default C2 IP address for cradle commands
- execution_settings: Execution Settings from the Operations page
"""

import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

CONFIG_DIR = Path.home() / ".config" / "NotSliver"
CONFIG_FILE = CONFIG_DIR / "config.yaml"

# Top-level scalar keys we persist
_PERSISTED_KEYS = {"sliver_config_path", "data_dir", "scripts_dir", "enumeration_dir", "c2_ip"}

# All allowed top-level keys (scalars + nested)
_ALL_KEYS = _PERSISTED_KEYS | {"execution_settings"}


def _load_raw() -> dict:
    """Load the full YAML file as a dict."""
    if not CONFIG_FILE.exists():
        return {}
    try:
        with open(CONFIG_FILE, "r") as f:
            data = yaml.safe_load(f)
        if not isinstance(data, dict):
            return {}
        return {k: v for k, v in data.items() if k in _ALL_KEYS}
    except Exception as e:
        logger.warning(f"Failed to read config file {CONFIG_FILE}: {e}")
        return {}


def _save_raw(data: dict) -> None:
    """Write the full dict to the YAML file."""
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(CONFIG_FILE, "w") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=True)
    except Exception as e:
        logger.warning(f"Failed to write config file {CONFIG_FILE}: {e}")


def load_config() -> dict:
    """Load configuration from the YAML file.

    Returns an empty dict if the file doesn't exist or can't be parsed.
    Includes both scalar settings and nested execution_settings.
    """
    return _load_raw()


def save_config(values: dict) -> None:
    """Merge the given key-value pairs into the YAML config file.

    Only keys in _PERSISTED_KEYS are written. Existing keys not in
    *values* are preserved.
    """
    current = _load_raw()
    for key, val in values.items():
        if key in _PERSISTED_KEYS:
            if val:
                current[key] = str(val)
            else:
                current.pop(key, None)
    _save_raw(current)


def save_key(key: str, value: str) -> None:
    """Save a single key to the YAML config file."""
    if key in _PERSISTED_KEYS:
        save_config({key: value})


def load_execution_settings() -> dict:
    """Load execution settings from the YAML config.

    Returns a dict with keys: process, process_args, ppid,
    execute_ppid, shellcode_pid. Missing keys use empty strings.
    """
    data = _load_raw()
    settings = data.get("execution_settings", {})
    if not isinstance(settings, dict):
        return {}
    return settings


def save_execution_settings(settings: dict) -> None:
    """Save execution settings to the YAML config.

    Accepts a dict with keys like process, process_args, ppid,
    execute_ppid, shellcode_pid.
    """
    data = _load_raw()
    data["execution_settings"] = {k: str(v) for k, v in settings.items() if v}
    _save_raw(data)
