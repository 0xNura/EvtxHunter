# EvtxHunter

Cross-platform command-line Windows Event Log (`.evtx`) and Sysmon threat hunting utility written in Python 3.10+. Designed as the third pillar of the Blue Team triage suite alongside EmlDissect and BinDissect.

Repository: https://github.com/0xNura/EvtxHunter

## Capabilities

- **Cross-Platform Binary `.evtx` & XML Parsing:** Uses the Rust-backed `evtx` parser (`PyEvtxParser`) to inspect `.evtx` files offline on Windows, Linux, and macOS without Windows-only APIs, alongside native support for exported Windows Event XML logs and streams.
- **Behavioral Rules Engine:** Loads Sigma-inspired JSON detection rules (`rules/default_rules.json` or custom `--rules` overrides) supporting `contains_any`, `contains_all`, `regex`, `endswith`, `equals`, `not_contains`, and public IP checks.
- **Multi-Stage Attack Chain Correlation:** Correlates brute-force bursts followed by successful logons, file-drop -> execution -> outbound network chains, and local account creation -> privileged group escalation.
- **IOC Defanging & Chronological Timeline:** Automatically defangs external IPv4 addresses and HTTP/HTTPS URLs (`185.220.101.42` -> `185[.]220[.]101[.]42`), generates a chronological incident timeline, and exports structured JSON and CSV reports.
- **Isolated Environment:** Runs strictly inside a project-local `.venv` via `Start_CLI.bat` (Windows) or `start_cli.sh` (Linux/macOS) with zero global package pollution.

## Project Layout

```text
EvtxHunter/
├── evtxhunter/
│   ├── cli.py           # Argument parsing and execution flow
│   ├── models.py        # Normalized event, rule match, and report dataclasses
│   ├── parser.py        # Binary .evtx and Windows Event XML parser
│   ├── rules_engine.py  # Behavioral rule loader and evaluator
│   ├── correlator.py    # Multi-stage intrusion chain correlator
│   └── exporter.py      # IOC defanging, timeline, console, JSON, and CSV output
├── rules/
│   └── default_rules.json
├── tests/
│   ├── generate_sample_events.py
│   └── test_evtxhunter.py
├── evtxhunter.py
├── Start_CLI.bat
├── start_cli.sh
├── build_exe.bat
└── requirements.txt
```

## Quick Start

### Windows (Isolated Launcher)

Double-click `Start_CLI.bat` or run it from a terminal. On first launch it creates `.venv\`, installs `requirements.txt`, prints `--help`, and opens an activated shell.

### Linux / macOS (Isolated Launcher)

```bash
chmod +x start_cli.sh
./start_cli.sh
```

### Manual Virtual Environment Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python evtxhunter.py --help
```

## Usage Examples

Analyze a single `.evtx` or `.xml` log file:

```bash
python evtxhunter.py Security.evtx
```

Recursively scan an entire triage directory and export JSON/CSV reports:

```bash
python evtxhunter.py --dir ./evtx_dumps --min-severity Medium --export-json report.json --export-csv findings.csv
```

Apply a custom ruleset:

```bash
python evtxhunter.py Sysmon.evtx --rules custom_rules.json --timeline
```

Suppress timeline output:

```bash
python evtxhunter.py Security.evtx --no-timeline
```

## Building Standalone Executable (Windows)

Run `build_exe.bat` to install PyInstaller inside `.venv\` and package `dist\evtxhunter.exe` with `rules/default_rules.json` bundled.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

Licensed under the GNU General Public License v3.0 (GPLv3). See [LICENSE](LICENSE).
