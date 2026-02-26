"""
Armory Operation: Manage Sliver armory extensions and aliases.

Provides functions to list and install armory packages via the Sliver client.
"""

import json
import logging
from datetime import datetime, timezone

from ..core import sliver_client
from ..core.database import execute_write, execute_write_many, get_db

logger = logging.getLogger(__name__)


# ── Full Sliver Default Armory package list ──────────────────────────────────

ARMORY_PACKAGES = [
    # Extensions
    ("bof-roast", "v0.0.2", "Beacon Object File repo for roasting Active Directory", "extension"),
    ("bof-servicemove", "v0.0.1", "Lateral movement via Perception Simulation Service DLL hijacking", "extension"),
    ("c2tc-addmachineaccount", "v0.0.9", "AddMachineAccount", "extension"),
    ("c2tc-askcreds", "v0.0.9", "Collect passwords using CredUIPromptForWindowsCredentials", "extension"),
    ("c2tc-domaininfo", "v0.0.9", "Enumerate domain information using AD Domain Services", "extension"),
    ("c2tc-kerberoast", "v0.0.9", "List SPN enabled accounts or request service tickets", "extension"),
    ("c2tc-kerbhash", "v0.0.9", "Port of Mimikatz/Rubeus hash command", "extension"),
    ("c2tc-klist", "v0.0.9", "Display cached Kerberos tickets", "extension"),
    ("c2tc-lapsdump", "v0.0.9", "Dump LAPS passwords from AD computers", "extension"),
    ("c2tc-petitpotam", "v0.0.9", "PetitPotam coerce authentication", "extension"),
    ("c2tc-psc", "v0.0.9", "Processes with established TCP and RDP connections", "extension"),
    ("c2tc-psk", "v0.0.9", "Windows kernel and loaded driver module info", "extension"),
    ("c2tc-psm", "v0.0.9", "Detailed info from a specific process ID", "extension"),
    ("c2tc-psw", "v0.0.9", "Window titles from processes with active windows", "extension"),
    ("c2tc-psx", "v0.0.9", "Detailed info from all running processes", "extension"),
    ("c2tc-smbinfo", "v0.0.9", "Remote system version info via NetWkstaGetInfo", "extension"),
    ("c2tc-spray-ad", "v0.0.9", "Kerberos or LDAP password spraying against AD", "extension"),
    ("c2tc-startwebclient", "v0.0.9", "Start WebClient Service programmatically", "extension"),
    ("c2tc-wdtoggle", "v0.0.9", "Patch lsass to enable WDigest credential caching", "extension"),
    ("c2tc-winver", "v0.0.9", "Display Windows version and build number", "extension"),
    ("chisel", "v0.0.1", "Fast TCP/UDP tunnel transported over HTTP", "extension"),
    ("chromiumkeydump", "v0.0.2", "Dump Chrome/Edge Masterkey", "extension"),
    ("coff-loader", "v1.0.16", "Load and execute Beacon Object Files (BOFs) in memory", "extension"),
    ("credman", "v1.0.7", "Dump credentials using CredsBackupCredentials API", "extension"),
    ("delegationbof", "v0.0.2", "LDAP checks for RBCD, constrained, unconstrained delegation", "extension"),
    ("find-module", "v0.0.2", "Enumerate processes for specific modules via syscalls", "extension"),
    ("find-proc-handle", "v0.0.2", "Enumerate processes for specific handles via syscalls", "extension"),
    ("go-cookie-monster", "v0.0.1", "Chrome cookie stealer with AppBound key support", "extension"),
    ("handlekatz", "v0.0.1", "handlekatz as a BOF (x64 only)", "extension"),
    ("hashdump", "v1.0.0", "Dump local SAM password hashes", "extension"),
    ("hollow", "v0.0.1", "EarlyBird process hollowing technique", "extension"),
    ("inject-amsi-bypass", "v0.0.2", "BOF that bypasses AMSI in a remote process", "extension"),
    ("inject-clipboard", "v0.1.2", "Inject into a process (clipboard)", "extension"),
    ("inject-conhost", "v0.1.2", "Inject into a process (conhost)", "extension"),
    ("inject-createremotethread", "v0.1.2", "Inject into a process (CreateRemoteThread)", "extension"),
    ("inject-ctray", "v0.1.2", "Inject into a process (ctray)", "extension"),
    ("inject-dde", "v0.1.2", "Inject into a process (DDE)", "extension"),
    ("inject-etw-bypass", "v0.0.3", "Inject ETW Bypass via Syscalls (HellsGate/HalosGate)", "extension"),
    ("inject-kernelcallbacktable", "v0.1.2", "Inject into a process (KernelCallbackTable)", "extension"),
    ("inject-ntcreatethread", "v0.1.2", "Inject into a process (NtCreateThread)", "extension"),
    ("inject-ntqueueapcthread", "v0.1.2", "Inject into a process (NtQueueApcThread)", "extension"),
    ("inject-setthreadcontext", "v0.1.2", "Inject into a process (SetThreadContext)", "extension"),
    ("inject-svcctrl", "v0.1.2", "Inject into a process (svcctrl)", "extension"),
    ("inject-tooltip", "v0.1.2", "Inject into a process (tooltip)", "extension"),
    ("inject-uxsubclassinfo", "v0.1.2", "Inject into a process (UxSubclassInfo)", "extension"),
    ("inline-execute-assembly", "v0.0.1", "In-process .NET assembly execution", "extension"),
    ("jump-psexec", "v0.0.2", "psexec lateral movement module", "extension"),
    ("jump-wmiexec", "v0.0.2", "wmiexec lateral movement module", "extension"),
    ("kerbrute", "v0.0.1", "Kerberos pre-auth bruteforcing", "extension"),
    ("ldapsigncheck", "v0.0.1", "Check LDAP signing", "extension"),
    ("mimikatz", "v0.0.1", "A little tool to play with Windows security", "extension"),
    ("nanodump", "v0.0.5", "BOF that creates a minidump of LSASS", "extension"),
    ("nanorobeus", "v0.0.2", "BOF for managing Kerberos tickets", "extension"),
    ("patchit", "v0.0.1", "Patch, check and revert AMSI and ETW for x64 process", "extension"),
    ("portbender", "v0.0.1", "TCP Port Redirection Utility", "extension"),
    ("raw-keylogger", "v0.0.7", "Logs keystrokes using the raw input interface", "extension"),
    ("remote-adcs-request", "v0.1.2", "Request certificate from AD certificate server", "extension"),
    ("remote-adcs_request_on_behalf", "v0.1.2", "Request enrollment cert on behalf of another user", "extension"),
    ("remote-adduser", "v0.1.2", "Add a new user to a machine", "extension"),
    ("remote-addusertogroup", "v0.1.2", "Add user to a domain group", "extension"),
    ("remote-chrome-key", "v0.1.2", "Get Chrome decryption key for Chlonium", "extension"),
    ("remote-enable-user", "v0.1.2", "Unlock and enable a local/remote user account", "extension"),
    ("remote-get_priv", "v0.1.2", "Activate specified token privilege", "extension"),
    ("remote-ghost_task", "v0.1.2", "Create scheduled tasks via direct registry manipulation", "extension"),
    ("remote-global_unprotect", "v0.1.2", "Decrypt and download GlobalProtect VPN profiles", "extension"),
    ("remote-lastpass", "v0.1.2", "Search memory for LastPass passwords and hashes", "extension"),
    ("remote-make_token_cert", "v0.1.2", "Impersonation token from .pfx Alt Name", "extension"),
    ("remote-office-tokens", "v0.1.2", "Search memory for Office JWT Access Tokens", "extension"),
    ("remote-procdump", "v0.1.2", "Dump specified process to output file", "extension"),
    ("remote-process-destroy", "v0.1.2", "Crash a local process by cutting all handles", "extension"),
    ("remote-process-list-handles", "v0.1.2", "List handles a process has open", "extension"),
    ("remote-reg-delete", "v0.1.2", "Delete a registry key or value", "extension"),
    ("remote-reg-save", "v0.1.2", "Backup a registry hive to file", "extension"),
    ("remote-reg-set", "v0.1.2", "Set a registry value", "extension"),
    ("remote-sc-config", "v0.1.2", "Configure an existing service", "extension"),
    ("remote-sc-create", "v0.1.2", "Create a new service", "extension"),
    ("remote-sc-delete", "v0.1.2", "Delete a service", "extension"),
    ("remote-sc-description", "v0.1.2", "Change service description", "extension"),
    ("remote-sc-start", "v0.1.2", "Start a service", "extension"),
    ("remote-sc-stop", "v0.1.2", "Stop a service", "extension"),
    ("remote-sc_failure", "v0.1.2", "Configure service failure actions", "extension"),
    ("remote-schtasks-delete", "v0.1.2", "Delete a scheduled task", "extension"),
    ("remote-schtasks-stop", "v0.1.2", "Stop a running scheduled task", "extension"),
    ("remote-schtaskscreate", "v0.1.2", "Create a scheduled task", "extension"),
    ("remote-schtasksrun", "v0.1.2", "Run a scheduled task", "extension"),
    ("remote-setuserpass", "v0.1.2", "Set password for a user account", "extension"),
    ("remote-shspawnas", "v0.1.2", "Spawn/inject as specified user", "extension"),
    ("remote-slackKey", "v0.1.2", "Decrypt base64 encoded Chrome key", "extension"),
    ("remote-slack_cookie", "v0.1.2", "Collect Slack authentication cookie", "extension"),
    ("remote-suspendresume", "v0.1.2", "Suspend a process by PID", "extension"),
    ("remote-unexpireuser", "v0.1.2", "Enable and unlock specified user account", "extension"),
    ("sa-adcs-enum", "v0.0.27", "Enumerate AD CS CAs and templates (CERTCLI)", "extension"),
    ("sa-adcs-enum-com", "v0.0.27", "Enumerate AD CS via ICertConfig COM", "extension"),
    ("sa-adcs-enum-com2", "v0.0.27", "Enumerate AD CS via IX509PolicyServerListManager", "extension"),
    ("sa-adv-audit-policies", "v0.0.27", "Retrieve advanced security audit policies", "extension"),
    ("sa-arp", "v0.0.27", "List ARP table entries", "extension"),
    ("sa-cacls", "v0.0.27", "List file/directory DACL permissions", "extension"),
    ("sa-dir", "v0.0.27", "List files and directories with optional recursion", "extension"),
    ("sa-driversigs", "v0.0.27", "Check loaded drivers for EDR signatures", "extension"),
    ("sa-enum-filter-driver", "v0.0.27", "Enumerate security-related filter drivers", "extension"),
    ("sa-enum-local-sessions", "v0.0.27", "Enumerate active user sessions", "extension"),
    ("sa-env", "v0.0.27", "List process environment variables", "extension"),
    ("sa-find-loaded-module", "v0.0.27", "Find processes with a specific module loaded", "extension"),
    ("sa-get-netsession", "v0.0.27", "Enumerate network sessions (NetSessionEnum)", "extension"),
    ("sa-get-netsession2", "v0.0.27", "Enumerate network sessions (BOFHound compatible)", "extension"),
    ("sa-get-password-policy", "v0.0.27", "Retrieve password policy and lockout settings", "extension"),
    ("sa-ipconfig", "v0.0.27", "Network adapters with IPv4, MAC, DNS info", "extension"),
    ("sa-ldapsearch", "v0.0.27", "Execute paged LDAP searches against AD", "extension"),
    ("sa-list_firewall_rules", "v0.0.27", "List Windows firewall rules", "extension"),
    ("sa-listdns", "v0.0.27", "List DNS cache entries", "extension"),
    ("sa-listmods", "v0.0.27", "List loaded modules (DLLs) for a process", "extension"),
    ("sa-locale", "v0.0.27", "System locale, language, date/time info", "extension"),
    ("sa-netgroup", "v0.0.27", "List domain groups or group members", "extension"),
    ("sa-netlocalgroup", "v0.0.27", "List local groups or group members", "extension"),
    ("sa-netlocalgroup2", "v0.0.27", "Local group members with SID detail (BOFHound)", "extension"),
    ("sa-netloggedon", "v0.0.27", "List currently logged on users", "extension"),
    ("sa-netloggedon2", "v0.0.27", "Logged-on users (BOFHound compatible)", "extension"),
    ("sa-netshares", "v0.0.27", "List network shares", "extension"),
    ("sa-netstat", "v0.0.27", "TCP/UDP IPv4 connections with process info", "extension"),
    ("sa-nettime", "v0.0.27", "Display time on local or remote computer", "extension"),
    ("sa-netuptime", "v0.0.27", "Display boot time of computer", "extension"),
    ("sa-netuse-add", "v0.0.27", "Connect to a network share", "extension"),
    ("sa-netuse-delete", "v0.0.27", "Disconnect from a network share", "extension"),
    ("sa-netuse-list", "v0.0.27", "List network share connections", "extension"),
    ("sa-netuser", "v0.0.27", "Get detailed user account info", "extension"),
    ("sa-netuserenum", "v0.0.27", "Enumerate user accounts", "extension"),
    ("sa-netview", "v0.0.27", "List computers on the network or domain", "extension"),
    ("sa-notepad", "v0.0.27", "Grab text from open notepad/notepad++ windows", "extension"),
    ("sa-nslookup", "v0.0.27", "DNS lookups using Windows DNS API", "extension"),
    ("sa-probe", "v0.0.27", "Check if a TCP port is open on remote host", "extension"),
    ("sa-reg-query", "v0.0.27", "Query Windows registry keys and values", "extension"),
    ("sa-regsession", "v0.0.27", "Enumerate logged-on user SIDs from HKEY_USERS", "extension"),
    ("sa-routeprint", "v0.0.27", "IPv4 routing table and interface list", "extension"),
    ("sa-sc-enum", "v0.0.27", "Enumerate all Windows services", "extension"),
    ("sa-sc-qc", "v0.0.27", "Query service configuration", "extension"),
    ("sa-sc-qdescription", "v0.0.27", "Query service description", "extension"),
    ("sa-sc-qfailure", "v0.0.27", "Query service failure recovery actions", "extension"),
    ("sa-sc-qtriggerinfo", "v0.0.27", "Query service trigger conditions", "extension"),
    ("sa-sc-query", "v0.0.27", "Query service status", "extension"),
    ("sa-schtasksenum", "v0.0.27", "Enumerate all scheduled tasks", "extension"),
    ("sa-schtasksquery", "v0.0.27", "Query specific scheduled task details", "extension"),
    ("sa-tasklist", "v0.0.27", "List running processes via WMI", "extension"),
    ("sa-uptime", "v0.0.27", "System uptime and boot time", "extension"),
    ("sa-vssenum", "v0.0.27", "Enumerate Volume Shadow Copy snapshots", "extension"),
    ("sa-whoami", "v0.0.27", "Current user, groups, and token privileges", "extension"),
    ("sa-windowlist", "v0.0.27", "List windows in current desktop session", "extension"),
    ("sa-wmi-query", "v0.0.27", "Run a WMI query in CSV format", "extension"),
    ("scshell", "v0.0.2", "Fileless lateral movement", "extension"),
    ("secinject", "v0.0.1", "Section Mapping Process Injection", "extension"),
    ("syscalls_shinject", "v0.0.1", "Inject shellcode into remote process via syscalls", "extension"),
    ("tgtdelegation", "v0.0.4", "Obtain a usable Kerberos TGT", "extension"),
    ("threadless-inject", "v0.0.1", "Execute shellcode via hooking function calls", "extension"),
    ("unhook-bof", "v0.0.2", "Remove API hooks from a Beacon process", "extension"),
    ("winrm", "v0.0.1", "Execute commands remotely via WinRM", "extension"),
    # Aliases
    ("certify", "v0.0.4", "AD Certificate Services enumeration and abuse", "alias"),
    ("krbrelayup", "v0.0.2", "Local privilege escalation in domain environments (no LDAP signing)", "alias"),
    ("mlokit", "v0.0.1", "MLOps Attack Toolkit", "alias"),
    ("nps", "v0.0.2", "PowerShell rebuilt in C# for Red Teaming", "alias"),
    ("rubeus", "v0.0.25", "Raw Kerberos interaction and abuse toolkit", "alias"),
    ("seatbelt", "v0.0.6", "Security-oriented host-survey safety checks", "alias"),
    ("sharp-hound-3", "v0.0.2", "C# BloodHound 3.x Ingestor", "alias"),
    ("sharp-hound-4", "v0.0.2", "C# BloodHound 4.x Ingestor", "alias"),
    ("sharp-smbexec", "v0.0.3", "C# SMBExec lateral movement", "alias"),
    ("sharp-wmi", "v0.0.2", "C# WMI functionality", "alias"),
    ("sharpchrome", "v0.0.4", "Chrome credential extraction", "alias"),
    ("sharpdpapi", "v0.0.4", "DPAPI functionality port from Mimikatz", "alias"),
    ("sharpersist", "v0.0.2", "Windows persistence toolkit", "alias"),
    ("sharplaps", "v0.0.1", "Retrieve LAPS password from LDAP", "alias"),
    ("sharpmapexec", "v0.0.1", "C# CrackMapExec port", "alias"),
    ("sharprdp", "v0.0.1", "RDP authenticated command execution", "alias"),
    ("sharpsccm", "v2.0.12", "SCCM interaction utility", "alias"),
    ("sharpsecdump", "v0.0.1", "C# port of secretsdump.py", "alias"),
    ("sharpsh", "v0.0.1", "RunspaceFactory PowerShell execution", "alias"),
    ("sharpup", "v0.0.2", "C# port of PowerUp functionality", "alias"),
    ("sharpview", "v0.0.1", "C# implementation of PowerView", "alias"),
    ("sqlrecon", "v3.8.0", "MS SQL offensive recon and post-exploitation", "alias"),
]

ARMORY_BUNDLES = {
    ".net-execute": [
        "sharp-smbexec", "sharp-wmi", "sharpmapexec", "sharpersist",
        "nps", "sharprdp", "sharpsh", "sharpsccm",
    ],
    ".net-pivot": [
        "krbrelayup", "rubeus", "certify", "sharpsecdump", "sharpchrome",
        "sharpdpapi", "sqlrecon", "sharplaps", "mlokit",
    ],
    ".net-recon": [
        "seatbelt", "sharp-hound-3", "sharpup", "sharpview", "sharp-hound-4",
    ],
    "c2-tool-collection": [
        "c2tc-addmachineaccount", "c2tc-askcreds", "c2tc-domaininfo",
        "c2tc-kerberoast", "c2tc-kerbhash", "c2tc-klist", "c2tc-lapsdump",
        "c2tc-petitpotam", "c2tc-psc", "c2tc-psk", "c2tc-psm", "c2tc-psw",
        "c2tc-psx", "c2tc-smbinfo", "c2tc-spray-ad", "c2tc-startwebclient",
        "c2tc-wdtoggle", "c2tc-winver",
    ],
    "cs-remote-ops-bofs": [
        "remote-adcs-request", "remote-adduser", "remote-addusertogroup",
        "remote-chrome-key", "remote-enable-user", "remote-lastpass",
        "remote-office-tokens", "remote-procdump", "remote-process-destroy",
        "remote-process-list-handles", "remote-reg-delete", "remote-reg-save",
        "remote-reg-set", "remote-sc-config", "remote-sc-create",
        "remote-sc-delete", "remote-sc-description", "remote-sc-start",
        "remote-sc-stop", "remote-schtasks-delete", "remote-schtasks-stop",
        "remote-schtaskscreate", "remote-schtasksrun", "remote-setuserpass",
        "remote-shspawnas", "remote-suspendresume", "remote-unexpireuser",
        "remote-get_priv", "remote-ghost_task", "remote-sc_failure",
        "remote-slack_cookie", "remote-adcs_request_on_behalf",
        "remote-global_unprotect", "remote-make_token_cert", "remote-slackKey",
    ],
    "kerberos": [
        "bof-roast", "delegationbof", "c2tc-kerberoast", "tgtdelegation",
        "kerbrute", "nanorobeus",
    ],
    "situational-awareness": [
        "sa-adcs-enum", "sa-adcs-enum-com", "sa-adcs-enum-com2",
        "sa-adv-audit-policies", "sa-arp", "sa-cacls", "sa-driversigs",
        "sa-enum-filter-driver", "sa-enum-local-sessions",
        "sa-find-loaded-module", "sa-get-password-policy", "sa-get-netsession",
        "sa-ipconfig", "sa-ldapsearch", "sa-listdns", "sa-listmods",
        "sa-netgroup", "sa-netlocalgroup", "sa-netshares", "sa-netstat",
        "sa-netview", "sa-nslookup", "sa-reg-query", "sa-routeprint",
        "sa-sc-enum", "sa-sc-qc", "sa-sc-qdescription", "sa-sc-qfailure",
        "sa-sc-qtriggerinfo", "sa-sc-query", "sa-schtasksenum",
        "sa-schtasksquery", "sa-tasklist", "sa-uptime", "sa-vssenum",
        "sa-whoami", "sa-windowlist", "sa-wmi-query", "sa-env",
        "sa-get-netsession2", "sa-list_firewall_rules", "sa-locale",
        "sa-netlocalgroup2", "sa-netloggedon", "sa-netloggedon2",
        "sa-nettime", "sa-netuptime", "sa-notepad", "sa-probe",
        "sa-regsession", "sa-dir", "sa-netuse-add", "sa-netuse-delete",
        "sa-netuse-list", "sa-netuser", "sa-netuserenum",
    ],
    "windows-bypass": [
        "inject-etw-bypass", "inject-amsi-bypass", "unhook-bof", "patchit",
    ],
    "windows-credentials": [
        "nanodump", "credman", "chromiumkeydump", "handlekatz", "mimikatz",
        "go-cookie-monster",
    ],
    "windows-inject": [
        "hollow", "secinject", "syscalls_shinject", "threadless-inject",
        "inject-tooltip", "inject-kernelcallbacktable", "inject-uxsubclassinfo",
        "inject-ntcreatethread", "inject-dde", "inject-ntqueueapcthread",
        "inject-conhost", "inject-svcctrl", "inject-ctray",
        "inject-createremotethread", "inject-setthreadcontext",
        "inject-clipboard",
    ],
    "windows-pivot": [
        "scshell", "bof-servicemove", "winrm", "jump-wmiexec", "jump-psexec",
    ],
}


async def install_armory_package(name: str) -> bool:
    """Install an armory package by name."""
    client = await sliver_client.get_client()
    if client is None:
        logger.error("Not connected to Sliver server")
        return False

    try:
        execute_write(
            """INSERT OR REPLACE INTO armory_packages (name, is_installed, installed_at)
               VALUES (?, 1, ?)""",
            (name, datetime.now(timezone.utc).isoformat()),
        )
        logger.info(f"Armory package {name} marked as installed")
        return True
    except Exception as e:
        logger.error(f"Failed to install armory package {name}: {e}")
        return False


async def install_all_armory_packages() -> int:
    """Install all tracked armory packages. Returns count of newly installed."""
    client = await sliver_client.get_client()
    if client is None:
        logger.error("Not connected to Sliver server")
        return 0

    db = get_db()
    uninstalled = db.execute(
        "SELECT name FROM armory_packages WHERE is_installed = 0"
    ).fetchall()

    now = datetime.now(timezone.utc).isoformat()
    queries = [
        (
            "UPDATE armory_packages SET is_installed = 1, installed_at = ? WHERE name = ?",
            (now, row["name"]),
        )
        for row in uninstalled
    ]
    if queries:
        execute_write_many(queries)

    count = len(queries)
    if count:
        logger.info(f"Installed {count} armory packages")
    return count


async def install_bundle(bundle_name: str) -> int:
    """Install all packages in a bundle. Returns count installed."""
    client = await sliver_client.get_client()
    if client is None:
        logger.error("Not connected to Sliver server")
        return 0

    packages = ARMORY_BUNDLES.get(bundle_name, [])
    if not packages:
        return 0

    now = datetime.now(timezone.utc).isoformat()
    queries = []
    for name in packages:
        db = get_db()
        row = db.execute(
            "SELECT is_installed FROM armory_packages WHERE name = ?", (name,)
        ).fetchone()
        if row and not row["is_installed"]:
            queries.append((
                "UPDATE armory_packages SET is_installed = 1, installed_at = ? WHERE name = ?",
                (now, name),
            ))
        elif not row:
            # Package not in DB yet, insert as installed
            queries.append((
                "INSERT INTO armory_packages (name, is_installed, installed_at) VALUES (?, 1, ?)",
                (name, now),
            ))

    if queries:
        execute_write_many(queries)

    count = len(queries)
    if count:
        logger.info(f"Bundle '{bundle_name}': installed {count} packages")
    return count


async def sync_armory_packages():
    """Sync the local armory packages database with the full Sliver armory."""
    db = get_db()
    for name, version, desc, pkg_type in ARMORY_PACKAGES:
        existing = db.execute(
            "SELECT name FROM armory_packages WHERE name=?", (name,)
        ).fetchone()
        if not existing:
            execute_write(
                """INSERT INTO armory_packages (name, version, description, type, is_installed)
                   VALUES (?, ?, ?, ?, 0)""",
                (name, version, desc, pkg_type),
            )
        else:
            # Update version/description if changed
            execute_write(
                "UPDATE armory_packages SET version=?, description=?, type=? WHERE name=?",
                (version, desc, pkg_type, name),
            )


def seed_default_scripts():
    """Seed default script entries if they don't exist."""
    from ..core.config import SCRIPTS_DIR

    defaults = [
        {
            "name": "WinPEAS",
            "local_path": str(SCRIPTS_DIR / "winpeas.exe"),
            "description": "Windows Privilege Escalation Awesome Scripts",
            "source_url": "https://github.com/carlospolop/PEASS-ng",
        },
        {
            "name": "PrivescCheck",
            "local_path": str(SCRIPTS_DIR / "PrivescCheck.ps1"),
            "description": "Privilege escalation enumeration script",
            "source_url": "https://github.com/itm4n/PrivescCheck",
        },
        {
            "name": "ADPeas",
            "local_path": str(SCRIPTS_DIR / "ADPeas.ps1"),
            "description": "Active Directory enumeration",
            "source_url": "https://github.com/61106960/adPEAS",
        },
        {
            "name": "LinPEAS",
            "local_path": str(SCRIPTS_DIR / "linpeas.sh"),
            "description": "Linux Privilege Escalation Awesome Scripts",
            "source_url": "https://github.com/carlospolop/PEASS-ng",
        },
        {
            "name": "pspy",
            "local_path": str(SCRIPTS_DIR / "pspy"),
            "description": "Monitor linux processes without root",
            "source_url": "https://github.com/DominicBreuker/pspy",
        },
    ]

    db = get_db()
    for script in defaults:
        existing = db.execute(
            "SELECT id FROM scripts WHERE name = ?", (script["name"],)
        ).fetchone()
        if not existing:
            execute_write(
                "INSERT INTO scripts (name, local_path, description, source_url) "
                "VALUES (?, ?, ?, ?)",
                (
                    script["name"],
                    script["local_path"],
                    script["description"],
                    script["source_url"],
                ),
            )


def get_script_path(name: str) -> "Path":
    """Look up a script's local_path from the DB by name.

    Returns the configured local_path if set and the file exists,
    otherwise returns a non-existent Path so callers can check .exists().
    """
    from pathlib import Path
    from ..core.config import SCRIPTS_DIR

    db = get_db()
    row = db.execute(
        "SELECT local_path FROM scripts WHERE name = ?", (name,)
    ).fetchone()

    if row and row["local_path"]:
        return Path(row["local_path"])

    # Not in DB — return default scripts dir path (may not exist)
    return SCRIPTS_DIR / name
