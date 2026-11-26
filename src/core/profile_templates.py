"""Profile command templates stored in ~/.config/NotSliver/profile_templates.yaml.

Each template is a reusable Sliver profile command with placeholders:
  {c2}   - C2 address (e.g. 192.168.1.10:443)
  {name} - Profile name (also used for --save filename)

Templates are stored as a YAML list of dicts with keys: name, command.
"""

import logging

import yaml

from .config_file import CONFIG_DIR

logger = logging.getLogger(__name__)

TEMPLATES_FILE = CONFIG_DIR / "profile_templates.yaml"

_DEFAULT_TEMPLATES = [
    {
        "name": "mTLS Beacon (shellcode)",
        "default_name": "mtls-beacon",
        "command": (
            "profiles new beacon --mtls {c2}"
            " --format shellcode --evasion"
            " --shellcode-encoder none --shellcode-bypass 1 --shellcode-entropy 3"
            " --seconds 5 --jitter 3 --arch amd64"
            " --save ~/cyber/postex-tools/payloads/{name}.bin {name}"
        ),
    },
    {
        "name": "HTTP Beacon (shellcode)",
        "default_name": "http-beacon",
        "command": (
            "profiles new beacon --http {c2}"
            " --format shellcode --evasion"
            " --shellcode-encoder none --shellcode-bypass 1 --shellcode-entropy 3"
            " --seconds 5 --jitter 3 --arch amd64"
            " --save ~/cyber/postex-tools/payloads/{name}.bin {name}"
        ),
    },
]


def _load_raw() -> list:
    if not TEMPLATES_FILE.exists():
        return []
    try:
        with open(TEMPLATES_FILE, "r") as f:
            data = yaml.safe_load(f)
        if isinstance(data, list):
            return data
        return []
    except Exception as e:
        logger.warning(f"Failed to read profile templates: {e}")
        return []


def _save_raw(templates: list) -> None:
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(TEMPLATES_FILE, "w") as f:
            yaml.dump(templates, f, default_flow_style=False, sort_keys=False)
    except Exception as e:
        logger.warning(f"Failed to write profile templates: {e}")


def load_templates() -> list:
    """Return all profile templates, seeding defaults if the file doesn't exist."""
    templates = _load_raw()
    if not templates and not TEMPLATES_FILE.exists():
        _save_raw(_DEFAULT_TEMPLATES)
        return list(_DEFAULT_TEMPLATES)

    # Backfill default_name from built-in defaults for matching templates
    defaults_by_name = {d["name"]: d for d in _DEFAULT_TEMPLATES}
    dirty = False
    for t in templates:
        if "default_name" not in t and t.get("name") in defaults_by_name:
            t["default_name"] = defaults_by_name[t["name"]]["default_name"]
            dirty = True
    if dirty:
        _save_raw(templates)

    return templates


def templatize_command(command: str) -> tuple[str, str]:
    """Replace concrete C2 addresses and profile name with {c2} and {name}.

    Returns (templatized_command, default_name).
    """
    import shlex

    tokens = shlex.split(command.strip())

    # Find C2 protocol flags and their values
    c2_flags = {"--mtls", "--wg", "--http", "--https", "--dns"}
    c2_addresses = []  # (index_of_value, address_string)

    # Find --name flag value and positional args
    name_idx = None
    profile_name = ""
    positional_indices = []

    i = 0
    # Skip leading "profiles new [beacon|session]"
    skip_words = {"profiles", "new", "beacon", "session"}
    while i < len(tokens) and tokens[i] in skip_words:
        i += 1

    while i < len(tokens):
        tok = tokens[i]
        if tok in c2_flags:
            if i + 1 < len(tokens):
                c2_addresses.append((i + 1, tokens[i + 1]))
                i += 2
                continue
        elif tok == "--save":
            # Skip --save and its value; the path gets templatized via
            # profile-name replacement since it typically contains {name}
            if i + 1 < len(tokens):
                i += 2
                continue
        elif tok in ("--name", "-n"):
            if i + 1 < len(tokens):
                name_idx = i + 1
                profile_name = tokens[i + 1]
                i += 2
                continue
        elif tok.startswith("-"):
            # Unknown flag — skip its value if next token isn't a flag
            if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                i += 2
                continue
        else:
            positional_indices.append(i)
        i += 1

    # Last positional is the profile name if --name wasn't used
    if not profile_name and positional_indices:
        name_idx = positional_indices[-1]
        profile_name = tokens[name_idx]

    default_name = profile_name

    # Rebuild command with placeholders by doing string replacements
    # We work on the original command string to preserve quoting/spacing
    result = command

    # Replace C2 addresses with {c2}
    # All C2 addresses for the same template get the same {c2} placeholder
    # (user fills in one C2 address that replaces all occurrences)
    for _, addr in c2_addresses:
        result = result.replace(addr, "{c2}")

    # Replace profile name with {name} — in --save path and as positional/--name arg
    if profile_name:
        result = result.replace(profile_name, "{name}")

    return result, default_name


def save_template(name: str, command: str) -> None:
    """Add or update a template by name. Templatizes the command first."""
    templatized, default_name = templatize_command(command)
    templates = _load_raw()
    for t in templates:
        if t.get("name") == name:
            t["command"] = templatized
            t["default_name"] = default_name
            _save_raw(templates)
            return
    templates.append({"name": name, "command": templatized, "default_name": default_name})
    _save_raw(templates)


def delete_template(name: str) -> bool:
    """Delete a template by name. Returns True if found and deleted."""
    templates = _load_raw()
    before = len(templates)
    templates = [t for t in templates if t.get("name") != name]
    if len(templates) < before:
        _save_raw(templates)
        return True
    return False


def render_template_command(command: str, c2: str, name: str) -> str:
    """Replace {c2} and {name} placeholders in a template command."""
    return command.replace("{c2}", c2).replace("{name}", name)
