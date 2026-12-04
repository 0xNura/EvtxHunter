"""Standard unittest suite for EvtxHunter."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from evtxhunter import parser as evtx_parser
from evtxhunter.cli import run_cli
from evtxhunter.correlator import correlate_events
from evtxhunter.exporter import defang_text
from evtxhunter.parser import parse_targets, parse_xml_stream
from evtxhunter.rules_engine import evaluate_events, load_rules
from tests.generate_sample_events import generate_samples


class TestEvtxHunter(unittest.TestCase):
    """End-to-end and unit tests for parser, rules engine, correlator, and exporter."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.samples_dir = Path(cls._tmpdir.name) / "samples"
        cls.sample_paths = generate_samples(cls.samples_dir)
        cls.default_rules = load_rules()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_default_rules_count_and_schema(self) -> None:
        self.assertGreaterEqual(len(self.default_rules), 15)
        for rule in self.default_rules:
            self.assertIn("id", rule)
            self.assertIn("title", rule)
            self.assertIn("severity", rule)
            self.assertIn("mitre_attack", rule)
            self.assertIn("event_ids", rule)

    def test_benign_events_produce_no_findings_or_chains(self) -> None:
        events, errors = parse_targets([self.sample_paths["benign"]])
        self.assertEqual(errors, [])
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0].timestamp, "2026-12-01T08:00:00Z")

        findings = evaluate_events(events, self.default_rules)
        chains = correlate_events(events)
        self.assertEqual(findings, [])
        self.assertEqual(chains, [])

    def test_concatenated_xml_stream_parsing(self) -> None:
        stream = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>1102</EventID>"
            '<TimeCreated SystemTime="2026-12-01T10:00:00.5000000Z"/>'
            "<Channel>Security</Channel><Computer>HOST-A</Computer></System>"
            "<EventData><Data Name=\"SubjectUserName\">admin1</Data></EventData>"
            "</Event>\n"
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>104</EventID>"
            '<TimeCreated SystemTime="2026-12-01T10:05:00Z"/>'
            "<Channel>System</Channel><Computer>HOST-A</Computer></System>"
            "<EventData/>"
            "</Event>"
        )
        events = parse_xml_stream(stream, source_file="stream.xml")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].event_id, 1102)
        self.assertEqual(events[0].timestamp, "2026-12-01T10:00:00Z")
        self.assertEqual(events[1].event_id, 104)

    def test_attack_detections_and_severity_filter(self) -> None:
        events, errors = parse_targets(
            [self.sample_paths["security"], self.sample_paths["sysmon"]]
        )
        self.assertEqual(errors, [])

        all_findings = evaluate_events(events, self.default_rules, min_severity="Low")
        rule_ids = {f.rule_id for f in all_findings}

        expected_rules = {
            "EVTX-001",  # Encoded PowerShell
            "EVTX-002",  # WINWORD -> powershell
            "EVTX-003",  # certutil -urlcache
            "EVTX-004",  # LSASS access
            "EVTX-007",  # 1102 Security log cleared
            "EVTX-008",  # 4720 local user created
            "EVTX-009",  # PowerShell public IP connection
            "EVTX-010",  # Dropped exe in Temp
            "EVTX-014",  # Execution from AppData\Local\Temp
            "EVTX-018",  # 4732 Administrators group add
        }
        self.assertTrue(expected_rules.issubset(rule_ids), f"Missing rules: {expected_rules - rule_ids}")

        crit_only = evaluate_events(events, self.default_rules, min_severity="Critical")
        self.assertTrue(all(f.severity == "Critical" for f in crit_only))
        self.assertTrue(len(crit_only) >= 3)

    def test_multi_stage_correlations(self) -> None:
        events, _ = parse_targets(
            [self.sample_paths["security"], self.sample_paths["sysmon"]]
        )
        chains = correlate_events(events)
        chain_ids = {c.chain_id for c in chains}
        self.assertEqual(chain_ids, {"CHAIN-001", "CHAIN-002", "CHAIN-003"})

    def test_defanging_external_ips_and_urls(self) -> None:
        raw = "Connected to 185.220.101.42 from 10.10.1.25 and fetched http://example.invalid/a.exe"
        defanged = defang_text(raw)
        self.assertIn("185[.]220[.]101[.]42", defanged)
        self.assertIn("10.10.1.25", defanged)
        self.assertIn("hxxp://example[.]invalid/a.exe", defanged)

    def test_custom_rules_override(self) -> None:
        custom_path = Path(self._tmpdir.name) / "custom_rules.json"
        custom_rules = {
            "rules": [
                {
                    "id": "CUSTOM-001",
                    "title": "Custom Runner Check",
                    "severity": "Medium",
                    "mitre_attack": "Execution",
                    "event_ids": [1],
                    "conditions": {
                        "CommandLine": {"contains_any": ["--check"]}
                    },
                }
            ]
        }
        custom_path.write_text(json.dumps(custom_rules), encoding="utf-8")

        events, _ = parse_targets([self.sample_paths["sysmon"]])
        loaded = load_rules(custom_path)
        findings = evaluate_events(events, loaded)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "CUSTOM-001")

    def test_cli_directory_triage_and_exports(self) -> None:
        out_json = Path(self._tmpdir.name) / "report.json"
        out_csv = Path(self._tmpdir.name) / "report.csv"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_cli(
                [
                    "--dir",
                    str(self.samples_dir),
                    "--min-severity",
                    "Medium",
                    "--export-json",
                    str(out_json),
                    "--export-csv",
                    str(out_csv),
                ]
            )

        self.assertEqual(rc, 0)
        stdout_text = buf.getvalue()
        self.assertIn("EvtxHunter Triage Summary", stdout_text)
        self.assertIn("CHAIN-001", stdout_text)
        self.assertIn("185[.]220[.]101[.]42", stdout_text)
        self.assertNotIn("185.220.101.42", stdout_text)
        self.assertIn("Chronological Incident Timeline", stdout_text)

        self.assertTrue(out_json.is_file())
        data = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(len(data["metadata"]["files_scanned"]), 3)
        self.assertEqual(len(data["correlated_chains"]), 3)
        self.assertGreaterEqual(len(data["findings"]), 8)
        self.assertGreater(len(data["timeline"]), 0)

        self.assertTrue(out_csv.is_file())
        with out_csv.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertTrue(any(r["record_type"] == "chain" for r in rows))
        self.assertTrue(any(r["record_type"] == "finding" for r in rows))

    def test_evtx_binary_parser_dispatch(self) -> None:
        fake_evtx = Path(self._tmpdir.name) / "Security.evtx"
        fake_evtx.write_bytes(b"ElfFile\x00")
        sample_xml = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><EventID>4688</EventID>"
            '<TimeCreated SystemTime="2026-12-01T11:00:00Z"/>'
            "<Channel>Security</Channel><Computer>HOST-B</Computer></System>"
            '<EventData><Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>'
            '<Data Name="CommandLine">cmd.exe /c whoami</Data></EventData>'
            "</Event>"
        )

        class _FakeParser:
            def __init__(self, path: str) -> None:
                self.path = path

            def records(self):
                return [{"event_record_id": 42, "timestamp": "2026-12-01T11:00:00Z", "data": sample_xml}]

        with patch.object(evtx_parser, "PyEvtxParser", _FakeParser):
            events, errors = parse_targets([fake_evtx])

        self.assertEqual(errors, [])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_id, 4688)
        self.assertEqual(events[0].record_id, 42)
        self.assertEqual(events[0].get("Image"), "C:\\Windows\\System32\\cmd.exe")


if __name__ == "__main__":
    unittest.main()
