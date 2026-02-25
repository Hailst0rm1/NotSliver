"""BOF (Beacon Object File) execution via Sliver's COFF loader extension.

Replicates the argument packing and extension registration logic from
Sliver's Go client so that BOFs can be called from sliver-py.

Usage:
    from .bof import call_bof, get_bof_path

    bof_path = get_bof_path("sa-env", "amd64")
    result = await call_bof(session, bof_path.read_bytes(), entrypoint="go")
    output = result.Output.decode("utf-8", errors="replace")
"""

import hashlib
import json
import logging
import struct
from pathlib import Path

from ..core.config import EXTENSIONS_DIR

logger = logging.getLogger(__name__)

# Standard Sliver client extensions directory
_SLIVER_CLIENT_EXTENSIONS = Path.home() / ".sliver-client" / "extensions"

# Search order for extension files
_EXTENSION_SEARCH_DIRS = [_SLIVER_CLIENT_EXTENSIONS, EXTENSIONS_DIR]

# COFF loader extension metadata (matches sliverarmory/COFFLoader extension.json)
_COFF_LOADER_ENTRYPOINT = "LoadAndRun"
_COFF_LOADER_FILES = {
    "amd64": "COFFLoader.x64.dll",
    "x86": "COFFLoader.x86.dll",
    "386": "COFFLoader.x86.dll",
}

# Track which loader hashes have been registered on which sessions
# to avoid redundant RegisterExtension RPCs.
_registered_loaders: dict[tuple[str, str], bool] = {}

# Map session arch values to BOF object file suffixes
_BOF_ARCH_SUFFIX = {"amd64": "x64", "x86": "x86", "386": "x86"}


class BOFArgsBuffer:
    """Packs arguments in Sliver's BOFArgsBuffer binary format.

    All integers are little-endian uint32. Strings include a null
    terminator and a 4-byte length prefix (counting the null byte).
    """

    def __init__(self):
        self._buf = bytearray()

    def add_short(self, val: int):
        self._buf += struct.pack("<H", val)

    def add_int(self, val: int):
        self._buf += struct.pack("<I", val)

    def add_string(self, s: str):
        encoded = s.encode("utf-8") + b"\x00"
        self._buf += struct.pack("<I", len(encoded))
        self._buf += encoded

    def add_wstring(self, s: str):
        encoded = s.encode("utf-16-le") + b"\x00"
        self._buf += struct.pack("<I", len(encoded))
        self._buf += encoded

    def add_data(self, data: bytes):
        self._buf += struct.pack("<I", len(data))
        self._buf += data

    def get_buffer(self) -> bytes:
        total = bytes(self._buf)
        return struct.pack("<I", len(total)) + total


def _find_extension_dir(command_name: str) -> Path | None:
    """Find extension directory by command_name across search paths.

    Searches ~/.sliver-client/extensions/ first, then EXTENSIONS_DIR.
    Matches by directory name, or by reading extension.json command_name.
    """
    for base in _EXTENSION_SEARCH_DIRS:
        if not base.is_dir():
            continue

        # Direct match: directory named after the command
        direct = base / command_name
        if direct.is_dir():
            return direct

        # Scan subdirectories for extension.json with matching command_name
        for subdir in base.iterdir():
            if not subdir.is_dir():
                continue
            manifest = subdir / "extension.json"
            if manifest.exists():
                try:
                    meta = json.loads(manifest.read_text())
                    if meta.get("command_name") == command_name:
                        return subdir
                except (json.JSONDecodeError, OSError):
                    continue

    return None


def get_bof_path(command_name: str, arch: str) -> Path | None:
    """Find a BOF .o file for the given extension command and target arch.

    Searches ~/.sliver-client/extensions/ and EXTENSIONS_DIR.
    Uses extension.json 'files' entries when available to find the
    correct binary for the arch, otherwise falls back to glob patterns.

    Returns the Path if found, None if the extension isn't installed.
    Raises FileNotFoundError if the directory exists but the .o file
    for the requested arch is missing.
    """
    ext_dir = _find_extension_dir(command_name)
    if ext_dir is None:
        return None

    suffix = _BOF_ARCH_SUFFIX.get(arch, "x64")

    # Try extension.json manifest for precise file lookup
    manifest = ext_dir / "extension.json"
    if manifest.exists():
        try:
            meta = json.loads(manifest.read_text())
            for file_entry in meta.get("files", []):
                if file_entry.get("arch") in (arch, suffix, "386" if arch == "x86" else None):
                    candidate = ext_dir / file_entry["path"]
                    if candidate.exists():
                        return candidate
        except (json.JSONDecodeError, OSError, KeyError):
            pass

    # Fallback: convention-based lookup (e.g. env.x64.o)
    # Strip common prefixes like "sa-" for the file stem
    stem = command_name
    for prefix in ("sa-", "c2tc-", "remote-"):
        if stem.startswith(prefix):
            stem = stem[len(prefix):]
            break

    bof_file = ext_dir / f"{stem}.{suffix}.o"
    if bof_file.exists():
        return bof_file

    # Last resort: any .o file in the directory
    for f in ext_dir.glob("*.o"):
        return f

    raise FileNotFoundError(
        f"No .o file for arch '{arch}' in {ext_dir}"
    )


def get_alias_path(alias_name: str) -> Path | None:
    """Find a .NET assembly for the given Sliver alias.

    Searches ~/.sliver-client/aliases/<name>/ for an alias.json manifest
    and resolves the assembly path from it.  Falls back to globbing for
    .exe files if no manifest is found.

    Returns the Path if found, None if the alias isn't installed.
    """
    aliases_dir = Path.home() / ".sliver-client" / "aliases"
    alias_dir = aliases_dir / alias_name
    if not alias_dir.is_dir():
        # Scan for alias.json with matching command_name
        if aliases_dir.is_dir():
            for subdir in aliases_dir.iterdir():
                if not subdir.is_dir():
                    continue
                manifest = subdir / "alias.json"
                if manifest.exists():
                    try:
                        meta = json.loads(manifest.read_text())
                        if meta.get("command_name") == alias_name:
                            alias_dir = subdir
                            break
                    except (json.JSONDecodeError, OSError):
                        continue
            else:
                return None
        else:
            return None

    # Try alias.json manifest
    manifest = alias_dir / "alias.json"
    if manifest.exists():
        try:
            meta = json.loads(manifest.read_text())
            # alias.json has "files" list with "path" and "os" keys
            for file_entry in meta.get("files", []):
                if file_entry.get("os") == "windows":
                    candidate = alias_dir / file_entry["path"]
                    if candidate.exists():
                        return candidate
            # Fallback: "path" at top level (some alias formats)
            if meta.get("path"):
                candidate = alias_dir / meta["path"]
                if candidate.exists():
                    return candidate
        except (json.JSONDecodeError, OSError, KeyError):
            pass

    # Fallback: any .exe in the directory
    for f in alias_dir.glob("*.exe"):
        return f

    return None


def _get_loader_path(arch: str) -> Path:
    """Resolve path to the COFF loader DLL for the given architecture."""
    filename = _COFF_LOADER_FILES.get(arch)
    if not filename:
        raise FileNotFoundError(f"No COFF loader binary for arch '{arch}'")

    loader_dir = _find_extension_dir("coff-loader")
    if loader_dir is None:
        raise FileNotFoundError(
            f"COFF loader not found — install it with 'armory install coff-loader' "
            f"or place {filename} in ~/.sliver-client/extensions/coff-loader/"
        )

    path = loader_dir / filename
    if not path.exists():
        raise FileNotFoundError(
            f"COFF loader binary {filename} not found in {loader_dir}"
        )
    return path


def pack_bof_args(bof_data: bytes, entrypoint: str = "go",
                  bof_args: bytes = b"") -> bytes:
    """Pack BOF binary + arguments in the format the COFF loader expects.

    The packed buffer contains:
      [total_length]
        [entrypoint string (null-terminated, length-prefixed)]
        [bof binary data (length-prefixed)]
        [bof arguments (length-prefixed)]
    """
    buf = BOFArgsBuffer()
    buf.add_string(entrypoint)
    buf.add_data(bof_data)
    buf.add_data(bof_args)
    return buf.get_buffer()


async def _ensure_loader_registered(session, arch: str) -> tuple[str, str]:
    """Register the COFF loader on the implant if needed.

    Returns (loader_hash, loader_entrypoint).
    """
    loader_path = _get_loader_path(arch)
    loader_data = loader_path.read_bytes()
    loader_hash = hashlib.sha256(loader_data).hexdigest()

    cache_key = (session.session_id, loader_hash)
    if cache_key in _registered_loaders:
        return loader_hash, _COFF_LOADER_ENTRYPOINT

    # Check if already loaded on the implant
    try:
        extensions = await session.list_extensions()
        if loader_hash in list(extensions.Names):
            _registered_loaders[cache_key] = True
            return loader_hash, _COFF_LOADER_ENTRYPOINT
    except Exception:
        pass  # If list fails, try registering anyway

    # Register the loader
    logger.info(f"Registering COFF loader on session {session.session_id[:8]}")
    await session.register_extension(
        name=loader_hash,
        data=loader_data,
        goos="windows",
        init="",
    )
    _registered_loaders[cache_key] = True
    return loader_hash, _COFF_LOADER_ENTRYPOINT


async def call_bof(session, bof_data: bytes, entrypoint: str = "go",
                   bof_args: bytes = b""):
    """Execute a BOF on the target via the COFF loader.

    Args:
        session: An InteractiveSession from sliver-py.
        bof_data: Raw bytes of the compiled .o BOF file.
        entrypoint: BOF entry function name (usually "go").
        bof_args: Pre-packed BOF arguments (empty for no-arg BOFs).

    Returns:
        CallExtension protobuf response with .Output bytes.

    Raises:
        FileNotFoundError: If the COFF loader DLL is not found.
        Exception: On RPC errors.
    """
    arch = session.arch
    loader_hash, loader_entry = await _ensure_loader_registered(session, arch)
    packed = pack_bof_args(bof_data, entrypoint, bof_args)
    return await session.call_extension(loader_hash, loader_entry, packed)
