"""Enumeration: local subprocess wrapper for autorecon-wrapped scanning."""

import asyncio
import json
import logging
import re
import uuid
from pathlib import Path

from ..core import task_manager
from ..core.database import execute_write, execute_write_many, get_db, set_engagement_variable

logger = logging.getLogger(__name__)


async def run_enumeration_scan(op_id: str, session_id: str, params: dict):
    """Run autorecon-wrapped as a local subprocess with real-time log streaming.

    Called by task_manager.submit_operation() which handles status transitions
    (pending -> running -> completed/failed/cancelled).

    Runs via sudo. The caller (start_enumeration route) verifies sudo access
    before submitting the operation.
    """
    engagement_id = params["engagement_id"]
    scan_type = params["scan_type"]
    targets = params["targets"]
    from ..core.config import ENUMERATION_DIR
    output_dir = params.get("output_dir", "").strip() or str(ENUMERATION_DIR)

    # Extract sudo password before storing params (don't persist it)
    sudo_password = params.pop("sudo_password", "")

    # Expand ~ to actual home directory
    output_dir = str(Path(output_dir).expanduser())

    scan_id = str(uuid.uuid4())

    inner_cmd = _build_command(scan_type, targets, output_dir, params)

    # If --use-kcache is enabled, pass KRB5CCNAME through sudo as an env var
    # (sudo strips environment by default; VAR=value after sudo args sets it)
    env_prefix = []
    if params.get("use_kcache") and params.get("krb5ccname"):
        env_prefix = [f"KRB5CCNAME={params['krb5ccname']}"]

    # Use sudo -S -k to read password from stdin (-k forces prompt, avoids cache ambiguity)
    # Fall back to sudo -n if no password provided (shouldn't happen — UI always prompts)
    if sudo_password:
        cmd = ["sudo", "-S", "-k"] + env_prefix + inner_cmd
    else:
        cmd = ["sudo", "-n"] + env_prefix + inner_cmd

    task_manager.log_operation(op_id, f"Scan type: {scan_type}")
    task_manager.log_operation(op_id, f"Targets: {targets}")
    task_manager.log_operation(op_id, f"Output dir: {output_dir}")
    task_manager.log_operation(op_id, f"Command: sudo {' '.join(inner_cmd)}")

    # Insert scan record (params no longer contains sudo_password)
    execute_write(
        "INSERT INTO enumeration_scans (id, engagement_id, operation_id, scan_type, output_dir, status, parameters) "
        "VALUES (?, ?, ?, ?, ?, 'running', ?)",
        (scan_id, engagement_id, op_id, scan_type, output_dir, json.dumps(params)),
    )

    # nxc writes hosts.txt in append mode and scans share a per-engagement
    # output dir, so a prior CIDR scan's hosts (e.g. a 192.168.190.0/24 run)
    # otherwise linger and get re-imported by later scans of a different range.
    # Start each CIDR scan from a fresh file; nxc only ever writes in-range IPs.
    hosts_path = Path(output_dir) / "hosts.txt"
    if scan_type == "cidr":
        hosts_path.unlink(missing_ok=True)

    # Record initial mtime of hosts.txt / krb5.conf so the watcher can detect
    # when nxc *regenerates* them (avoids importing stale files from previous runs)
    krb5_path = Path(output_dir) / "krb5.conf"
    initial_hosts_mtime = hosts_path.stat().st_mtime if hosts_path.exists() else None
    initial_krb5_mtime = krb5_path.stat().st_mtime if krb5_path.exists() else None

    proc = None
    watcher_task = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

        # Store PID for kill support
        execute_write(
            "UPDATE enumeration_scans SET pid = ? WHERE id = ?",
            (proc.pid, scan_id),
        )
        task_manager.log_operation(op_id, f"Process started (PID {proc.pid})")

        # Write all stdin data in one go: sudo password (if any) + "N" to decline
        # the CIDR auto-rerun prompt. sudo -S -k reads exactly one line for the
        # password; the remaining "N\n" is passed to the child process.
        if sudo_password:
            proc.stdin.write(sudo_password.encode() + b"\nN\n")
        else:
            proc.stdin.write(b"N\n")
        await proc.stdin.drain()
        proc.stdin.close()

        # Start background watcher for hosts.txt / krb5.conf
        watcher_task = asyncio.create_task(
            _watch_output_dir(
                op_id, engagement_id, output_dir,
                initial_hosts_mtime, initial_krb5_mtime,
                sudo_password,
            )
        )

        # Stream output line by line
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip("\n\r")
            if text:
                task_manager.log_operation(op_id, text)

        await proc.wait()

        if proc.returncode == 0:
            task_manager.log_operation(op_id, "Scan completed successfully")
            execute_write(
                "UPDATE enumeration_scans SET status = 'completed' WHERE id = ?",
                (scan_id,),
            )
        else:
            task_manager.log_operation(
                op_id, f"Scan exited with code {proc.returncode}", level="warn"
            )
            execute_write(
                "UPDATE enumeration_scans SET status = 'completed' WHERE id = ?",
                (scan_id,),
            )

        # Create a loot entry so enumeration appears in Results
        _create_enumeration_loot(op_id, scan_id, engagement_id, scan_type, targets, output_dir)

    except asyncio.CancelledError:
        task_manager.log_operation(op_id, "Scan cancelled", level="warn")
        execute_write(
            "UPDATE enumeration_scans SET status = 'cancelled' WHERE id = ?",
            (scan_id,),
        )
        if proc and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=5)
            except Exception:
                proc.kill()
        raise
    except Exception as e:
        task_manager.log_operation(op_id, f"Scan failed: {e}", level="error")
        execute_write(
            "UPDATE enumeration_scans SET status = 'failed' WHERE id = ?",
            (scan_id,),
        )
        raise
    finally:
        # Cancel watcher and do a final import pass
        if watcher_task and not watcher_task.done():
            watcher_task.cancel()
            try:
                await watcher_task
            except asyncio.CancelledError:
                pass

        # Final import pass — always import hosts first, then parse krb5
        # so DC hostname resolution has fresh hostname data
        _import_hosts_file(op_id, engagement_id, output_dir, sudo_password)
        _parse_and_set_krb5(op_id, engagement_id, output_dir)


def _build_command(scan_type: str, targets: str, output_dir: str, params: dict) -> list[str]:
    """Build the autorecon-wrapped command line."""
    cmd = ["autorecon-wrapped", "-o", output_dir]

    if scan_type == "cidr":
        cmd.extend(["-c", targets])
    else:
        # Target mode: pass each target with -t
        cmd.extend(["-t", targets])

    if params.get("unprivileged"):
        cmd.append("-PE")

    if params.get("dc_ip"):
        cmd.extend(["-dc-ip", params["dc_ip"]])

    if params.get("domain"):
        cmd.extend(["-d", params["domain"]])

    if params.get("username"):
        cmd.extend(["-u", params["username"]])

    if params.get("password"):
        cmd.extend(["-p", params["password"]])

    if params.get("nt_hash"):
        cmd.extend(["-H", params["nt_hash"]])

    if params.get("aes_key"):
        cmd.extend(["--aesKey", params["aes_key"]])

    if params.get("use_kcache"):
        cmd.append("--use-kcache")

    if params.get("ports"):
        cmd.extend(["--ports", params["ports"]])

    if params.get("tags"):
        cmd.extend(["--tags", params["tags"]])

    if params.get("extra_args"):
        # Split extra args on whitespace, preserving quoted strings
        import shlex
        try:
            extra = shlex.split(params["extra_args"])
        except ValueError:
            extra = params["extra_args"].split()
        cmd.extend(extra)

    return cmd


async def _watch_output_dir(
    op_id: str,
    engagement_id: str,
    output_dir: str,
    initial_hosts_mtime: float | None,
    initial_krb5_mtime: float | None,
    sudo_password: str = "",
):
    """Periodically check the output directory for new/updated hosts.txt and krb5.conf.

    Uses mtime comparison to avoid importing stale files from previous runs.
    A file is considered "new" if it either didn't exist before the scan started
    or its mtime has changed since then.
    """
    imported_hosts = False
    imported_krb5 = False

    while True:
        await asyncio.sleep(3)

        if not imported_hosts:
            hosts_path = Path(output_dir) / "hosts.txt"
            if hosts_path.exists():
                current_mtime = hosts_path.stat().st_mtime
                if initial_hosts_mtime is None or current_mtime > initial_hosts_mtime:
                    imported_hosts = True
                    _import_hosts_file(op_id, engagement_id, output_dir, sudo_password)

        if not imported_krb5:
            krb5_path = Path(output_dir) / "krb5.conf"
            if krb5_path.exists():
                current_mtime = krb5_path.stat().st_mtime
                if initial_krb5_mtime is None or current_mtime > initial_krb5_mtime:
                    imported_krb5 = True
                    # Import hosts first in case they arrived at the same time,
                    # so DC resolution has fresh data
                    if not imported_hosts:
                        hosts_path2 = Path(output_dir) / "hosts.txt"
                        if hosts_path2.exists():
                            h_mtime = hosts_path2.stat().st_mtime
                            if initial_hosts_mtime is None or h_mtime > initial_hosts_mtime:
                                imported_hosts = True
                                _import_hosts_file(op_id, engagement_id, output_dir, sudo_password)
                    _parse_and_set_krb5(op_id, engagement_id, output_dir)

        if imported_hosts and imported_krb5:
            break


def _import_hosts_file(
    op_id: str, engagement_id: str, output_dir: str, sudo_password: str = "",
):
    """Import hosts.txt into engagement_hostnames table."""
    hosts_path = Path(output_dir) / "hosts.txt"
    if not hosts_path.exists():
        return

    try:
        content = hosts_path.read_text()
        queries = []
        count = 0
        for line in content.strip().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            ip = parts[0]
            for hostname in parts[1:]:
                queries.append((
                    "INSERT OR REPLACE INTO engagement_hostnames "
                    "(engagement_id, ip_address, hostname, source) VALUES (?, ?, ?, 'autorecon')",
                    (engagement_id, ip, hostname),
                ))
                count += 1

        if queries:
            execute_write_many(queries)
            task_manager.log_operation(
                op_id, f"Imported {count} hostname entries from hosts.txt"
            )
            _sync_etc_hosts(engagement_id, op_id, sudo_password)
    except Exception as e:
        task_manager.log_operation(
            op_id, f"Failed to import hosts.txt: {e}", level="warn"
        )


def _parse_and_set_krb5(op_id: str, engagement_id: str, output_dir: str):
    """Parse krb5.conf and set DOMAIN, DC, KRB5_CONFIG variables.

    For DC, resolve the KDC hostname to an IP using engagement_hostnames
    (populated from hosts.txt). Falls back to the hostname if no IP is found.
    """
    krb5_path = Path(output_dir) / "krb5.conf"
    if not krb5_path.exists():
        return

    try:
        content = krb5_path.read_text()

        # Extract default_realm from [libdefaults]
        realm_match = re.search(r"default_realm\s*=\s*(\S+)", content)
        domain = realm_match.group(1) if realm_match else None

        # Extract kdc from inside [realms] section (not dns_lookup_kdc)
        # Look for "kdc = <value>" inside a realm block (indented, after [realms])
        realms_match = re.search(r"\[realms\](.*?)(?:\[|\Z)", content, re.DOTALL)
        kdc_hostname = None
        if realms_match:
            realms_block = realms_match.group(1)
            kdc_match = re.search(r"^\s+kdc\s*=\s*(\S+)", realms_block, re.MULTILINE)
            kdc_hostname = kdc_match.group(1) if kdc_match else None

        # Resolve KDC hostname to IP using engagement_hostnames
        dc = None
        if kdc_hostname:
            db = get_db()
            row = db.execute(
                "SELECT ip_address FROM engagement_hostnames "
                "WHERE engagement_id = ? AND hostname = ? COLLATE NOCASE",
                (engagement_id, kdc_hostname),
            ).fetchone()
            if row:
                dc = row["ip_address"]
                task_manager.log_operation(
                    op_id, f"Resolved KDC {kdc_hostname} -> {dc}"
                )
            else:
                # Fallback to hostname
                dc = kdc_hostname

        updates = []
        if domain:
            set_engagement_variable(engagement_id, "DOMAIN", domain)
            updates.append(f"DOMAIN={domain}")
        if dc:
            set_engagement_variable(engagement_id, "DC", dc)
            updates.append(f"DC={dc}")

        krb5_abs = str(krb5_path.resolve())
        set_engagement_variable(engagement_id, "KRB5_CONFIG", krb5_abs)
        updates.append(f"KRB5_CONFIG={krb5_abs}")

        if updates:
            task_manager.log_operation(
                op_id, f"Set variables from krb5.conf: {', '.join(updates)}"
            )
    except Exception as e:
        task_manager.log_operation(
            op_id, f"Failed to parse krb5.conf: {e}", level="warn"
        )


def _sync_etc_hosts(engagement_id: str, op_id: str, sudo_password: str = ""):
    """Sync engagement hostnames to /etc/hosts after auto-import.

    Uses the ipmap.sh approach: sed to remove old # ipmap lines, then append.
    On NixOS, sed -i breaks the symlink and creates a regular file.
    Uses sudo -S with password if provided, otherwise tries sudo -n.
    """
    import subprocess

    try:
        db = get_db()
        hostnames = db.execute(
            "SELECT ip_address, hostname FROM engagement_hostnames WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()

        # Build script: remove old ipmap lines, append new ones
        script_lines = ['sed -i "/# ipmap$/d" /etc/hosts']
        for row in hostnames:
            ip = row["ip_address"]
            hn = row["hostname"]
            script_lines.append(f'echo "{ip}    {hn}    # ipmap" >> /etc/hosts')
        script = "\n".join(script_lines) + "\n"

        if sudo_password:
            result = subprocess.run(
                ["sudo", "-S", "-k", "bash", "-c", script],
                input=(sudo_password + "\n").encode(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=10,
            )
        else:
            result = subprocess.run(
                ["sudo", "-n", "bash", "-c", script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=10,
            )

        if result.returncode != 0:
            stderr = result.stderr.decode().strip()
            if "password is required" in stderr:
                task_manager.log_operation(
                    op_id,
                    "Could not auto-sync /etc/hosts (sudo needs password). "
                    "Use the Sync button on the Hostnames tab.",
                    level="warn",
                )
            else:
                task_manager.log_operation(
                    op_id, f"Failed to sync /etc/hosts: {stderr}", level="warn"
                )
        else:
            task_manager.log_operation(
                op_id, f"Synced {len(hostnames)} entries to /etc/hosts"
            )
    except Exception as e:
        task_manager.log_operation(
            op_id, f"Failed to sync /etc/hosts: {e}", level="warn"
        )


def _create_enumeration_loot(
    op_id: str, scan_id: str, engagement_id: str,
    scan_type: str, targets: str, output_dir: str,
):
    """Create a loot entry for the completed enumeration scan."""
    try:
        output_path = Path(output_dir)
        total_size = 0
        if output_path.exists():
            for f in output_path.rglob("*"):
                if f.is_file():
                    try:
                        total_size += f.stat().st_size
                    except OSError:
                        pass

        name = f"Enumeration ({scan_type})"

        # Resolve targets to hostnames from engagement_hostnames if possible
        hostname = targets
        try:
            db = get_db()
            # For single IPs, try to find a hostname mapping
            target_list = [t.strip() for t in targets.split(",")]
            resolved = []
            for target in target_list:
                row = db.execute(
                    "SELECT hostname FROM engagement_hostnames "
                    "WHERE engagement_id = ? AND ip_address = ? LIMIT 1",
                    (engagement_id, target),
                ).fetchone()
                resolved.append(row["hostname"] if row else target)
            hostname = ", ".join(resolved)
        except Exception:
            pass

        execute_write(
            "INSERT INTO loot (operation_id, session_id, loot_type, name, description, "
            "file_path, size_bytes, hostname, engagement_id) "
            "VALUES (?, ?, 'enumeration', ?, ?, ?, ?, ?, ?)",
            (
                op_id,
                scan_id,  # store scan_id as session_id for linking
                name,
                f"autorecon-wrapped {scan_type} scan output",
                output_dir,
                total_size,
                hostname,
                engagement_id,
            ),
        )
    except Exception as e:
        logger.warning("Failed to create enumeration loot entry: %s", e)
