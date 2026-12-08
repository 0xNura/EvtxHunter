# EvtxHunter

> Python 3.10+ | DFIR - Blue Team | Isolated `.venv` | GNU GPLv3.

---

## Overview

**EvtxHunter** is a cross-platform command-line Windows Event Log (`.evtx`) and Sysmon threat hunting utility written in Python 3.10+. Backed by a Rust-powered binary EVTX parser (`evtx`), it runs offline on Windows, Linux, and macOS inside an isolated project-local virtual environment (`.venv`), evaluates Sigma-inspired behavioral rules, correlates multi-stage attack chains, defangs network IOCs, and reconstructs chronological incident timelines.

## Features

### Log Forensics & Threat Hunting
- **Cross-Platform Binary `.evtx` & XML Parsing:** Parses native Windows `.evtx` files (`Security`, `System`, `Sysmon`, `PowerShell`) as well as exported `.xml` event logs offline without relying on Windows-only COM APIs.
- **Zero System Pollution (`Start_CLI.bat` / `start_cli.sh`):** Automatically creates and activates a project-local `.venv` folder on first launch, keeping all dependencies isolated inside the repository directory.
- **Sigma-Inspired Behavioral Rules (`rules/default_rules.json`):** Ships with built-in detection rules mapped to **MITRE ATT&CK** covering encoded PowerShell execution, suspicious Office/browser child processes, LOLBin abuse (`certutil`, `mshta`, `rundll32`, `regsvr32`, `bitsadmin`), LSASS credential access, malicious service/scheduled task creation, audit log clearing (`1102` / `104`), privilege escalation, and suspicious Sysmon network connections.
- **Multi-Stage Attack Chain Correlator:** Automatically links related events across time windows to flag brute-force followed by successful logon (`4625` -> `4624`), dropper-to-C2 execution chains (`Sysmon 11` -> `1` -> `3`), and local account creation followed by administrator group escalation (`4720` -> `4732`).
- **Chronological Incident Timeline & Defanging:** Reconstructs a unified UTC attack timeline across single files or full triage directories (`--dir`) and defangs external IP addresses and URLs (`185.220.101.42` -> `185[.]220[.]101[.]42`).
- **Exports:** Saves structured findings, correlated chains, and timelines to **JSON** (`--export-json`) and **CSV** (`--export-csv`).

## Project Structure

```text
EvtxHunter/
├── evtxhunter/
│   ├── __init__.py
│   ├── cli.py
│   ├── models.py
│   ├── parser.py
│   ├── rules_engine.py
│   ├── correlator.py
│   └── exporter.py
├── rules/
│   └── default_rules.json
├── tests/
│   ├── __init__.py
│   ├── generate_sample_events.py
│   └── test_evtxhunter.py
├── evtxhunter.py
├── Start_CLI.bat
├── start_cli.sh
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

## Prerequisites

- [Python 3.10](https://python.org) or higher.
- `evtx >= 0.8.1` (installed automatically inside `.venv` on first launch).

## Installation & Quick Start

```bash
git clone https://github.com/0xNura/EvtxHunter
cd EvtxHunter
```

### Windows (Isolated `.venv` Launcher)
1. Double-click **`Start_CLI.bat`** (or run `.\Start_CLI.bat` in PowerShell/CMD).
2. On first run, it automatically creates `.venv\`, installs `requirements.txt` locally inside the project folder, and opens a ready-to-use terminal.

### Linux / macOS
```bash
chmod +x start_cli.sh
./start_cli.sh
```

## CLI Options & Usage

```text
python evtxhunter.py <file.evtx|file.xml> [options]
python evtxhunter.py --dir <folder_path> [options]

Options:
  --dir <folder>            Recursively scan all .evtx and .xml files in a directory
  --rules <rules.json>      Use a custom JSON rules file instead of rules/default_rules.json
  --min-severity <level>    Filter findings by minimum severity (Low, Medium, High, Critical)
  --timeline                Display chronological incident timeline (enabled on detections)
  --no-timeline             Hide chronological incident timeline from console output
  --export-json <out.json>  Export full triage report, chains, and timeline to JSON
  --export-csv <out.csv>    Export detection findings to CSV
  -h, --help                Show help message and exit
```

### Usage Examples

```cmd
# Analyze a single Windows .evtx log file
python evtxhunter.py Security.evtx

# Batch triage an entire folder of exported .evtx / .xml logs
python evtxhunter.py --dir ".\evtx_dumps" --min-severity High

# Export findings and chronological timeline to JSON and CSV
python evtxhunter.py Sysmon.evtx --export-json report.json --export-csv findings.csv

# Run with custom behavioral rules
python evtxhunter.py Security.evtx --rules ".\rules\custom_rules.json"
```

## Generating Test Samples & Running Unit Tests

Because raw attack logs are not committed to the repository, **EvtxHunter** includes a synthetic log generator (`tests/generate_sample_events.py`) that creates realistic benign and multi-stage attack Windows Event logs inside `tests/samples/`:

```cmd
# 1. Generate synthetic attack & benign logs in tests/samples/
python tests\generate_sample_events.py

# 2. Run EvtxHunter on a generated attack scenario (Brute-force -> Admin escalation -> Log clearing)
python evtxhunter.py tests\samples\security_attack.xml

# 3. Or scan all generated sample files at once
python evtxhunter.py --dir tests\samples

# 4. Run the built-in unit test suite
python -m unittest discover -s tests -v
```

## Disclaimer

For educational, defensive, and authorized forensic analysis only.

## License

Licensed under the **GNU General Public License v3.0 (GPLv3)**. See [LICENSE](LICENSE) for details.
