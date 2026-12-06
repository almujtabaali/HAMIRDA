# HAMIRDA
<img width="1340" height="698" alt="image" src="https://github.com/user-attachments/assets/dda767f7-e7d7-4327-900d-d99c8a43d214" />

**Terminal-native reconnaissance and attack-surface intelligence for authorized security assessments.**

HAMIRDA is a Python/Textual command-line workspace for collecting, organizing, and comparing reconnaissance observations. It combines a focused terminal interface with a task view, local reports, a local scope-change baseline, and an optional OpenCode MCP bridge.

> **Authorization required:** Use HAMIRDA only for domains and systems you own or have explicit permission to assess.

## Highlights

- **DNS Resolver** — A, AAAA, NS, MX, SOA, TXT and related DNS intelligence.
- **Host Atlas** — certificate-transparency subdomain discovery and HTTP status checks.
- **Exposure** — curated TCP port checks with service and banner details.
- **Neighbors** — reverse-IP and related-host discovery.
- **Credential Surface** — references to leaked login/credential URLs from the configured upstream intelligence source.
- **Per-host workspace** — sitemap/route discovery, directory discovery, and JavaScript mining.
- **Task Manager** — view discovery phase states and request cancellation of an active scope run.
- **Data Usage** — RX/TX byte deltas from system network counters. These counters are system-wide, not process-specific.
- **HTML Reports** — export a portable report containing the observations captured in the current session.
- **Scope Drift Radar** — compare each report with the previous saved snapshot and highlight newly observed or no-longer-seen hosts and ports.
- **OpenCode MCP** — expose selected HAMIRDA functions to OpenCode through a local stdio MCP server.

## What makes Scope Drift Radar different?

A normal recon run gives you a snapshot. Scope Drift Radar gives you a simple history-aware view:

1. The first report for a scope establishes a local baseline.
2. Later reports compare the current host and host:port sets with that baseline.
3. The report highlights new hosts, missing hosts, new ports, and missing ports.
4. Baselines are stored locally; no external account or hosted dashboard is required.

Baseline location:

```text
~/.local/share/hamirda/baselines/
```

Reports location:

```text
~/.local/share/hamirda/reports/
```

The comparison is observational: a missing host or port does not by itself prove that a service was removed or that a vulnerability exists.

## Requirements

- Python 3.10+
- Linux terminal (Arch Linux is a supported usage environment)
- Internet connectivity for external intelligence sources and network checks
- Dependencies listed in `requirements.txt`

## Install on Linux

```bash
sudo pacman -S --needed python python-pip

git clone https://github.com/almujtabaali/HAMIRDA.git
cd HAMIRDA

python -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt

python main.py
```

You can also start directly with a target:

```bash
python main.py example.com
```

## Generate a report

1. Start HAMIRDA and enter an authorized domain.
2. Allow the discovery phases to collect observations.
3. Open **Reports** in the left navigation.
4. Select **Generate HTML report**.
5. Open the saved HTML file in your browser.

Reports are saved under:

```text
~/.local/share/hamirda/reports/
```

The first report creates a Scope Drift Radar baseline. Later reports for the same scope show changes relative to the previously saved snapshot.

## OpenCode MCP integration

HAMIRDA includes `hamirda_mcp.py`, a local MCP server using stdio.

The configured tools are:

- `list_scope_history` — read saved Watchtower/scope history.
- `dns_intelligence` — retrieve DNS intelligence for a supplied domain.
- `inspect_common_ports` — inspect HAMIRDA's curated common TCP ports for a supplied host.

### Configure OpenCode

1. Install HAMIRDA dependencies in `.venv`.
2. Open `opencode.jsonc`.
3. Replace `/absolute/path/HAMIRDA` with the actual absolute project path.
4. Merge the `mcp` configuration into your OpenCode project configuration.
5. From the project directory, verify the connection:

```bash
opencode mcp list
```

Example command entry:

```json
{
  "type": "local",
  "command": [
    "/absolute/path/HAMIRDA/.venv/bin/python",
    "/absolute/path/HAMIRDA/hamirda_mcp.py"
  ],
  "timeout": 30000
}
```

## Project layout

```text
HAMIRDA/
├── main.py
├── hamirda_mcp.py
├── models.py
├── utils.py
├── requirements.txt
├── opencode.jsonc
├── tools/
│   ├── dnsinfo.py
│   ├── ports.py
│   ├── reverseip.py
│   ├── leakedurls.py
│   ├── sitemap.py
│   ├── dirbrute.py
│   ├── jsminer.py
│   ├── shodan_ports.py
│   ├── scope_radar.py
│   └── certsub/
└── ui/
    ├── app.py
    ├── styles.py
    ├── workspace.py
    └── phases/
```

## Data and privacy

- Reports and Scope Drift Radar baselines are stored locally under your home directory.
- Do not publish reports that contain sensitive target information without permission.
- Data Usage displays operating-system network-counter deltas; other programs' traffic can be included.
- External intelligence sources may be unavailable, rate-limited, or change their response formats.

## Development checks

Run a syntax check:

```bash
python -m compileall -q .
```

## License and attribution

HAMIRDA contains upstream-derived code from **oORecon** by **Hilmi Azizi**. The upstream MIT license and copyright notice are retained in `LICENSE`; see `UPSTREAM.md` for provenance and a description of HAMIRDA-specific additions.

Please preserve the upstream license notice when redistributing. HAMIRDA-specific additions do not remove or replace the upstream license obligations.
