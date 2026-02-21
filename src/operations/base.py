"""Base operation utilities shared by all operation modules."""

import gzip
import logging
from pathlib import Path

from ..core import sliver_client, task_manager
from ..core.async_bridge import submit_async
from ..core.database import execute_write
from ..core.config import LOOT_DIR

logger = logging.getLogger(__name__)


class BaseOperation:
    """Mixin providing common operation utilities."""

    def __init__(self, op_id: str, session_id: str, target_type: str = "session", action_id: str = None):
        self.op_id = op_id
        self.session_id = session_id
        self.target_type = target_type
        self.action_id = action_id

    def log(self, message: str, level: str = "info"):
        task_manager.log_operation(self.op_id, message, level, action_id=self.action_id)

    def log_cmd(self, cmd_type: str, exe: str, args: list = None, dest: str = None):
        """Log a Sliver command in console-style format.

        Examples:
            op.log_cmd("execute", "cmd.exe", ["/c", "set"])
            op.log_cmd("upload", "winpeas.exe", dest="C:\\Windows\\Temp\\wp.exe")
            op.log_cmd("rm", "C:\\Windows\\Temp\\wp.exe")
            op.log_cmd("download", "C:\\Users\\user\\.ssh\\authorized_keys")
        """
        if cmd_type == "upload" and dest:
            self.log(f"[*] {cmd_type} -- {exe} -> {dest}")
        elif args:
            parts = " ".join(str(a) for a in args)
            self.log(f"[*] {cmd_type} -- {exe} {parts}")
        else:
            self.log(f"[*] {cmd_type} -- {exe}")

    async def get_session(self):
        """Get interactive session (backward compat)."""
        return await sliver_client.interact_session(self.session_id)

    async def get_interact(self):
        """Get interactive session or beacon depending on target_type."""
        if self.target_type == "beacon":
            return await sliver_client.interact_beacon(self.session_id)
        return await sliver_client.interact_session(self.session_id)

    def store_loot(
        self,
        loot_type: str,
        name: str,
        content: str = None,
        file_path: str = None,
        remote_path: str = None,
        description: str = None,
        size_bytes: int = None,
    ):
        execute_write(
            """INSERT INTO loot (operation_id, session_id, action_id, loot_type, name,
               description, file_path, content, remote_path, size_bytes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                self.op_id,
                self.session_id,
                self.action_id,
                loot_type,
                name,
                description,
                file_path,
                content,
                remote_path,
                size_bytes,
            ),
        )

        # Also push to Sliver server loot store (fire-and-forget)
        try:
            data = None
            if file_path and Path(file_path).exists():
                data = Path(file_path).read_bytes()
            elif content:
                data = content.encode("utf-8")
            if data:
                loot_name = f"{name} [{self.session_id[:8]}]"
                submit_async(sliver_client.server_loot_add(loot_name, data))
        except Exception:
            pass  # Best-effort, don't fail the operation


def extract_download_data(dl) -> bytes:
    """Extract raw file bytes from a Sliver Download protobuf.

    Sliver compresses download data with gzip by default.
    The Encoder field indicates the compression method.
    """
    data = dl.Data
    if not data:
        return b""
    if getattr(dl, "Encoder", "") == "gzip":
        try:
            data = gzip.decompress(data)
        except (gzip.BadGzipFile, OSError):
            pass  # Not actually gzip, use raw data
    return data


def _normalize_text_encoding(data: bytes) -> bytes:
    """Detect UTF-16/BOM encoded text and convert to UTF-8.

    Windows files (e.g. PowerShell history) are often UTF-16LE with BOM,
    which renders as garbage if read as UTF-8.
    """
    # UTF-16 BOM (LE or BE) — use 'utf-16' which auto-detects and strips BOM
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16").encode("utf-8")
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    # UTF-8 BOM
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:]
    # Heuristic: lots of null bytes interspersed usually means UTF-16 without BOM
    if len(data) > 4 and (data[1::2] == b"\x00" * (len(data) // 2)):
        try:
            return data.decode("utf-16-le").encode("utf-8")
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
    return data


_TEXT_EXTENSIONS = {".txt", ".ps1", ".log", ".csv", ".xml", ".json", ".ini", ".cfg", ".conf"}


def save_loot_file(op_id: str, session_id: str, filename: str, data: bytes) -> str:
    """Save loot file to local filesystem, return path."""
    loot_dir = LOOT_DIR / session_id[:8] / op_id[:8]
    loot_dir.mkdir(parents=True, exist_ok=True)

    safe_name = "".join(c if c.isalnum() or c in ".-_" else "_" for c in filename)
    file_path = loot_dir / safe_name

    # Normalize encoding for text files so they render properly
    ext = Path(filename).suffix.lower()
    if ext in _TEXT_EXTENSIONS:
        data = _normalize_text_encoding(data)

    with open(file_path, "wb") as f:
        f.write(data)

    return str(file_path)
