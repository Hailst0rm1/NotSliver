"""Auto-update the vendored ParsingPeas parser from GitHub."""

import hashlib
import logging
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)

REMOTE_URL = "https://raw.githubusercontent.com/YuvalMil/ParsingPeas/main/parser.py"
LOCAL_PATH = Path(__file__).parent / "peas_parser.py"


def update_peas_parser():
    """Fetch parser.py from GitHub; replace local copy if SHA256 differs."""
    try:
        remote_content = urllib.request.urlopen(REMOTE_URL, timeout=5).read()
    except Exception as e:
        if LOCAL_PATH.exists():
            logger.debug(f"ParsingPeas update check skipped (network): {e}")
            return
        raise RuntimeError(f"Cannot download ParsingPeas parser and no local copy exists: {e}")

    remote_hash = hashlib.sha256(remote_content).hexdigest()

    if LOCAL_PATH.exists():
        local_hash = hashlib.sha256(LOCAL_PATH.read_bytes()).hexdigest()
        if local_hash == remote_hash:
            logger.debug("ParsingPeas parser is up to date")
            return

    LOCAL_PATH.write_bytes(remote_content)
    logger.info("Updated ParsingPeas parser to latest version")
