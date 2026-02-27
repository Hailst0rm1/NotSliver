# NotSliver

A web-based operator tool for [Sliver C2](https://github.com/BishopFox/sliver), built with Flask and HTMX. Designed as a streamlined GUI for managing implants, running operations, and collecting loot during penetration testing engagements.

![Dashboard](images/dashboard.png)

## Features

- **Dashboard** — Unified view of active sessions, beacons, listeners, and recent operations with auto-migrate support
- **Listeners** — Create and manage HTTP/HTTPS/mTLS/WireGuard/DNS listeners, stage listeners, and pivot listeners (TCP/Named Pipe)
- **Profiles** — Generate implant profiles with full configuration (formats, evasion, C2 options)
- **Operations** — Configurable action-based system with per-action parameters, execution settings, and grouped action categories
- **Results** — Browse, rename, and bulk-manage collected loot with ANSI color rendering for tool output
- **Armory** — Install and manage Sliver armory packages (extensions and aliases) with bundle support
- **BOF Execution** — Native COFF loader integration for running Beacon Object Files (sa-env, sa-whoami, hollow, etc.)
- **Settings** — Sliver connection management, data directory, scripts directory, C2 IP, and auto-migrate configuration

### Operations

![Operations](images/operation.png)

#### Windows

| Module | Capabilities |
|--------|-------------|
| **Discovery** | sa-whoami, environment variables, PS history, user file collection, root directory listing, adPEAS |
| **Execution** | Execute Assembly, execute shellcode, execute commands, EarlyBird process hollowing (hollow BOF) |
| **Persistence** | Deploy Ligolo, add SSH key, elevate session user |
| **Privilege Escalation** | systeminfo, Service Binary Hijack, SharpUp, PrivescCheck, WinPEAS |

#### Linux

| Module | Capabilities |
|--------|-------------|
| **Discovery** | System info, network info, user enumeration, installed tools check, `/etc/shadow` collection |
| **Collection** | SSH keys, bash history, crontabs, SUID binaries, writable directories, `/etc/passwd` |
| **Privilege Escalation** | LinPEAS (20min timeout), pspy process monitoring |
| **Persistence** | Deploy Ligolo, SSH authorized key injection, cron persistence, admin user creation |

#### Execution Settings

Collapsible per-method configuration for process spoofing:
- **execute-assembly / sideload** — Sacrificial process, process arguments, parent PID
- **execute** — Parent PID spoofing for direct command execution
- **execute-shellcode** — Injection target process (name or PID)

### Results

![Results](images/results.png)

Browse collected loot with filtering by session and type. Bulk select, delete, rename, and download results. View detailed output with ANSI color rendering.

![Result Detail](images/result-output.png)

### Auto-Migrate

When enabled (default), new sessions are automatically migrated based on integrity level:
- **Medium** integrity → `explorer.exe`
- **High** integrity → `lsass.exe`

### Pivot Listeners

Create pivot listeners through active sessions to reach isolated network segments:
- **TCP** — Bind to an interface and port on the target (default: `0.0.0.0:9898`)
- **Named Pipe** — Create a named pipe on Windows targets (default: `MsFteWds`)

## Requirements

- Python >= 3.11
- A running [Sliver C2 server](https://github.com/BishopFox/sliver) with an operator config file

## Installation

```bash
# Clone the repository
git clone git@github.com:Hailst0rm1/NotSliver.git
cd NotSliver

# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -e .

# Install sliver-py from GitHub master (required for extension support)
pip install git+https://github.com/moloch--/sliver-py.git@master
```

### NixOS

A `shell.nix` is included for NixOS users:

```bash
nix-shell
# or with direnv:
direnv allow
```

## Usage

```bash
# Start with default settings (binds to 0.0.0.0:5000)
notsliver

# Specify a Sliver operator config
notsliver --config /path/to/operator.cfg

# Custom host/port and data directory
notsliver --host 127.0.0.1 --port 8080 --data-dir /opt/notsliver-data

# Debug mode
notsliver --debug
```

Then open `http://<your-ip>:5000` in your browser.

### Data Directory

All runtime data (database, loot, payloads, scripts) is stored in `~/.config/NotSliver/` by default. This can be overridden via:
- `--data-dir` CLI flag
- Settings page in the web UI
- `~/.config/NotSliver/config.yaml`

### First-Time Setup

1. Navigate to **Settings** and enter your Sliver operator config path
2. Click **Connect** to establish a connection to the Sliver server
3. Set the **Scripts Directory** to point to where your scripts live (WinPEAS, PrivescCheck, LinPEAS, etc.)
4. Go to **Armory** and install the extension bundles you need

## Project Structure

```
NotSliver/
├── src/
│   ├── main.py                 # Entry point and CLI
│   ├── core/
│   │   ├── config.py           # Application configuration
│   │   ├── config_file.py      # YAML config persistence
│   │   ├── database.py         # SQLite database and schema
│   │   ├── output_parser.py    # ANSI output parsing
│   │   ├── sliver_client.py    # Sliver gRPC client wrapper
│   │   ├── sliver_proto.py     # Raw protobuf helpers
│   │   ├── task_manager.py     # Operation lifecycle management
│   │   └── async_bridge.py     # Sync/async bridging
│   ├── operations/
│   │   ├── action_runner.py    # Generic action execution engine
│   │   ├── base.py             # Shared operation helpers
│   │   ├── bof.py              # COFF loader / BOF execution
│   │   ├── collection.py       # Windows discovery operations
│   │   ├── execution.py        # Windows execution operations
│   │   ├── privesc.py          # Windows privilege escalation
│   │   ├── persistence.py      # Windows persistence mechanisms
│   │   ├── linux_collection.py # Linux collection operations
│   │   ├── linux_privesc.py    # Linux privilege escalation (LinPEAS, pspy)
│   │   ├── linux_persistence.py# Linux persistence mechanisms
│   │   ├── callback.py         # Ligolo deployment (cross-platform)
│   │   ├── adpeas.py           # AD enumeration
│   │   ├── armory.py           # Armory package management
│   │   └── seed_actions.py     # Default action templates
│   └── web/
│       ├── app.py              # Flask app factory
│       ├── routes/             # Blueprint route modules
│       ├── templates/          # Jinja2 HTML templates
│       └── static/             # CSS and JS assets
├── pyproject.toml
├── requirements.txt
└── shell.nix
```

## License

This tool is intended for authorized penetration testing and security research only. Use responsibly.
