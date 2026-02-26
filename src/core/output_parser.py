"""Reusable output parser framework for tool artifacts.

Parsers are registered by action_id pattern and extract structured
findings from raw tool output.  Each parser returns:

- findings: list of Finding(severity, title, detail)
    severity is "high", "medium", or "low"
- segments: list of Segment(label, severity, content)
    content is raw text (may contain ANSI) to display in a panel

The registry matches action_ids using fnmatch-style patterns so a
single parser can cover multiple action variants.

To add a new parser, define a function with signature:
    def parse_xxx(text: str, action_id: str) -> ParseResult
and register it with:
    register("pattern", parse_xxx)
"""

import re
from dataclasses import dataclass, field
from fnmatch import fnmatch


@dataclass
class Finding:
    severity: str  # "high", "medium", "low"
    title: str
    detail: str = ""


@dataclass
class Segment:
    label: str
    severity: str  # "high", "medium", "low"
    # list of (text, highlight) where highlight is:
    #   False  = no highlight
    #   True   = highlight entire line
    #   str    = highlight only that substring within the line
    lines: list = field(default_factory=list)


@dataclass
class ParseResult:
    findings: list = field(default_factory=list)
    segments: list = field(default_factory=list)

    @property
    def severity_counts(self) -> dict:
        """Return {high: N, medium: N, low: N} counts based on total matched entries."""
        counts = {"high": 0, "medium": 0, "low": 0}
        for seg in self.segments:
            if seg.severity in counts:
                highlighted = sum(1 for _, h in seg.lines if h is not False and h)
                counts[seg.severity] += highlighted
        return counts


# Parser registry: list of (pattern, parser_fn)
_PARSERS: list[tuple[str, callable]] = []


def register(pattern: str, parser_fn):
    """Register a parser function for action_ids matching pattern."""
    _PARSERS.append((pattern, parser_fn))


def parse_output(text: str, action_id: str) -> ParseResult | None:
    """Run the first matching parser for the given action_id.

    Returns None if no parser matches (no analysis available).
    """
    if not text or not action_id:
        return None
    for pattern, parser_fn in _PARSERS:
        if fnmatch(action_id, pattern):
            try:
                return parser_fn(text, action_id)
            except Exception:
                return None
    return None


def severity_counts_for(text: str, action_id: str) -> dict | None:
    """Lightweight: just return severity counts without full parse segments.

    Used by the results index to show indicators without heavy parsing.
    Returns None if no parser matches.
    """
    result = parse_output(text, action_id)
    if result is None:
        return None
    return result.severity_counts


# ---------------------------------------------------------------------------
# Built-in parsers
# ---------------------------------------------------------------------------

# Dangerous privileges that enable privilege escalation
_DANGEROUS_PRIVILEGES = {
    "SeImpersonatePrivilege": "Allows token impersonation — enables potato-style SYSTEM escalation (e.g. GodPotato, PrintSpoofer).",
    "SeAssignPrimaryTokenPrivilege": "Allows assigning process tokens — enables spawning processes as other users including SYSTEM.",
    "SeTcbPrivilege": "Acts as part of the operating system — grants near-unrestricted access equivalent to SYSTEM.",
    "SeBackupPrivilege": "Allows reading any file bypassing ACLs — enables SAM/SYSTEM hive extraction for credential dumping.",
    "SeRestorePrivilege": "Allows writing any file bypassing ACLs — enables DLL hijacking or overwriting protected system files.",
    "SeCreateTokenPrivilege": "Allows creating arbitrary access tokens — can forge tokens with any privilege set.",
    "SeLoadDriverPrivilege": "Allows loading kernel drivers — enables loading a vulnerable driver for kernel-level code execution.",
    "SeTakeOwnershipPrivilege": "Allows taking ownership of any securable object — can seize control of protected files, keys, and services.",
    "SeDebugPrivilege": "Allows debugging any process — enables reading LSASS memory for credential extraction.",
}


def _parse_sa_whoami(text: str, action_id: str) -> ParseResult:
    """Parse sa-whoami BOF output for dangerous privileges that are Enabled."""
    result = ParseResult()
    found_privs = {}

    for line in text.splitlines():
        for priv_name, explanation in _DANGEROUS_PRIVILEGES.items():
            if priv_name in line and "Enabled" in line:
                found_privs[priv_name] = (explanation, line.strip())

    if not found_privs:
        return result

    # One finding per dangerous privilege
    for priv_name, (explanation, _) in found_privs.items():
        result.findings.append(Finding(
            severity="high",
            title=priv_name,
            detail=explanation,
        ))

    # One segment with all the matching lines; highlight only the privilege name
    seg = Segment(label="Dangerous Privileges", severity="high")
    for priv_name, (_, raw_line) in found_privs.items():
        seg.lines.append((raw_line, priv_name))
    result.segments.append(seg)

    return result


register("win-discover-whoami", _parse_sa_whoami)


# WinPEAS ANSI color codes:
#   \x1b[1;31m  (bold red)     = "ansi_color_bad" in WinPEAS source = Critical
#   \x1b[31m    (red)          = "ansi_color_red" = Important findings
#
#   Not every colored line is a finding; WinPEAS uses colors for headers,
#   separators, and informational output too.  We filter those out.

# Regex to strip all ANSI escape sequences for plain-text analysis
_ANSI_STRIP_RE = re.compile(r"\x1b\[[0-9;]*m")

# WinPEAS section header patterns to skip
_WINPEAS_SKIP_RE = re.compile(
    r"^[\s═╔╗╚╝║▬─\-+*]+$|"          # box-drawing and separator lines
    r"^\s*[▼▲●◆]\s|"                  # bullet markers used in headers
    r"^.*WinPEAS.*$|"                  # WinPEAS banner lines
    r"^.*https?://|"                   # any URL reference (HackTricks, etc.)
    r"^.*@hacktricks|"                 # twitter handles
    r"^.*HTB\s|"                       # HTB references
    r"^.*training\.hacktricks|"        # training links
    r"^.*Follow on|"                   # social media lines
    r"^.*Learn Cloud|"                 # learning promo lines
    r"^.*Respect on|"                  # HTB respect lines
    r"^\s*$",                          # empty lines
    re.IGNORECASE,
)

# Legend/informational color description lines
_WINPEAS_LEGEND_RE = re.compile(
    r"^\s*(Red|Yellow|Green|Cyan|Blue|Gray|White|DarkCyan)\b.*\b(Indicates|indicates|means)\b",
    re.IGNORECASE,
)

# WinPEAS category header line pattern (e.g. "+----------» Category name")
# WinPEAS uses various Unicode chars after the dashes: », ►, ╣, ╗, etc.
_WINPEAS_CATEGORY_RE = re.compile(
    r"^\s*\+[-─]+.\s*(\S.{3,})",
)

# Regex for WinPEAS colored entries: bold+red (critical) or plain red (important)
_WINPEAS_CRITICAL_RE = re.compile(r"\x1b\[1;31m")
_WINPEAS_RED_RE = re.compile(r"\x1b\[31m")


def _parse_winpeas(text: str, action_id: str) -> ParseResult:
    """Parse WinPEAS output using ANSI color codes as severity indicators.

    Groups matched lines by their WinPEAS category header.
    """
    result = ParseResult()
    lines = text.splitlines()

    # First pass: identify category headers and classify colored lines
    current_category = "Uncategorized"

    # category -> list of (line_text, severity)
    critical_by_cat: dict[str, list[str]] = {}
    red_by_cat: dict[str, list[str]] = {}

    for line in lines:
        # Check for category header
        cat_match = _WINPEAS_CATEGORY_RE.match(_ANSI_STRIP_RE.sub("", line))
        if cat_match:
            current_category = cat_match.group(1).strip()
            continue

        plain = _ANSI_STRIP_RE.sub("", line).strip()
        if not plain or len(plain) < 5:
            continue
        if _WINPEAS_SKIP_RE.match(plain):
            continue
        if _WINPEAS_LEGEND_RE.match(plain):
            continue

        is_critical = bool(_WINPEAS_CRITICAL_RE.search(line))
        is_red = bool(_WINPEAS_RED_RE.search(line)) and not is_critical

        if is_critical:
            critical_by_cat.setdefault(current_category, []).append(line.strip())
        elif is_red:
            red_by_cat.setdefault(current_category, []).append(line.strip())

    # Count totals
    total_critical = sum(len(v) for v in critical_by_cat.values())
    total_red = sum(len(v) for v in red_by_cat.values())

    if total_critical:
        result.findings.append(Finding(
            severity="high",
            title=f"Found {total_critical} critical finding{'s' if total_critical != 1 else ''}",
            detail="WinPEAS flagged these as critical (bold red) — likely exploitable for privilege escalation.",
        ))
        # Single segment with category headers as non-highlighted lines
        seg = Segment(label=f"Critical ({total_critical})", severity="high")
        for cat, cat_lines in critical_by_cat.items():
            seg.lines.append((f"+----------\u00bb {cat}", False))
            for l in cat_lines:
                seg.lines.append((l, True))
            seg.lines.append(("", False))  # blank separator between categories
        # Remove trailing blank
        if seg.lines and seg.lines[-1] == ("", False):
            seg.lines.pop()
        result.segments.append(seg)

    if total_red:
        result.findings.append(Finding(
            severity="medium",
            title=f"Found {total_red} important finding{'s' if total_red != 1 else ''}",
            detail="WinPEAS flagged these as important (red) — worth investigating for escalation paths.",
        ))
        seg = Segment(label=f"Important ({total_red})", severity="medium")
        for cat, cat_lines in red_by_cat.items():
            seg.lines.append((f"+----------\u00bb {cat}", False))
            for l in cat_lines:
                seg.lines.append((l, True))
            seg.lines.append(("", False))
        if seg.lines and seg.lines[-1] == ("", False):
            seg.lines.pop()
        result.segments.append(seg)

    return result


register("win-discover-winpeas*", _parse_winpeas)
register("win-privesc-winpeas*", _parse_winpeas)
