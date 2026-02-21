# NotSliver

A web-based operator tool for [Sliver C2](https://github.com/BishopFox/sliver), built with Flask and HTMX. Designed as a streamlined GUI for managing implants, running operations, and collecting loot during penetration testing engagements.

## Features

- **Dashboard** — Unified view of active sessions, beacons, listeners, and recent operations
- **Listeners** — Create and manage HTTP/HTTPS/mTLS/WireGuard/DNS listeners
- **Profiles** — Generate implant profiles with full configuration (formats, evasion, C2 options)
- **Operations** — Configurable action-based system with per-action parameters (Discovery, Privilege Escalation, Persistence, Enumeration)
- **Results** — Browse collected loot from both local operations and the Sliver server loot store
- **Armory** — Install and manage Sliver armory packages (extensions and aliases) with bundle support
- **BOF Execution** — Native COFF loader integration for running Beacon Object Files (sa-env, sa-whoami, etc.)
- **Settings** — Sliver connection management, data directory, and scripts directory configuration

### Operation Modules

| Module | Capabilities |
|--------|-------------|
| **Collection** | PS history, environment variables, user file collection, WinPEAS |
| **Privilege Escalation** | systeminfo, PrivescCheck, WinPEAS (execute-assembly/shellcode) |
| **Persistence** | SSH key injection, admin user creation, OpenSSH, Ligolo deployment |
| **Enumeration** | ADPeas Active Directory enumeration |
| **BOF** | Generic COFF loader for any Sliver armory BOF extension |

### UI

- Catppuccin Mocha dark theme
- Real-time updates via HTMX polling
- ANSI color rendering for tool output (WinPEAS, etc.)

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
# Start with default settings (binds to 127.0.0.1:5000)
notsliver

# Specify a Sliver operator config
notsliver --config /path/to/operator.cfg

# Custom host/port and data directory
notsliver --host 0.0.0.0 --port 8080 --data-dir /opt/notsliver-data

# Debug mode
notsliver --debug
```

Then open `http://127.0.0.1:5000` in your browser.

### First-Time Setup

1. Navigate to **Settings** and enter your Sliver operator config path
2. Click **Connect** to establish a connection to the Sliver server
3. Set the **Scripts Directory** to point to where your scripts live (WinPEAS, PrivescCheck, etc.)
4. Go to **Armory** and install the extension bundles you need

## Project Structure

```
NotSliver/
├── src/
│   ├── main.py                 # Entry point and CLI
│   ├── core/
│   │   ├── config.py           # Application configuration
│   │   ├── database.py         # SQLite database and schema
│   │   ├── sliver_client.py    # Sliver gRPC client wrapper
│   │   ├── task_manager.py     # Operation lifecycle management
│   │   └── async_bridge.py     # Sync/async bridging
│   ├── operations/
│   │   ├── action_runner.py    # Generic action execution engine
│   │   ├── bof.py              # COFF loader / BOF execution
│   │   ├── collection.py       # Discovery operations
│   │   ├── privesc.py          # Privilege escalation
│   │   ├── persistence.py      # Persistence mechanisms
│   │   ├── callback.py         # Ligolo deployment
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
