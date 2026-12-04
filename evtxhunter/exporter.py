"""Reporting, IOC defanging, timeline rendering, and JSON/CSV export."""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from evtxhunter.models import (
    SEVERITY_ORDER,
    AnalysisReport,
    CorrelatedChain,
    NormalizedEvent,
    RuleMatch,
    TimelineEntry,
    is_external_ip,
)


_URL_RE = re.compile(r"\b(https?)://([^\s/\"'<>]+)(/[^\s\"'<>]*)?", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def defang_text(text: str) -> str:
    """Defang external IPv4 addresses and HTTP/HTTPS URLs in output strings."""
    if not text:
        return ""

    def _replace_url(match: re.Match[str]) -> str:
        scheme = match.group(1).lower()
        host_port = match.group(2)
        path = match.group(3) or ""
        defanged_scheme = "hxxps" if scheme == "https" else "hxxp"
        if ":" in host_port:
            host, port = host_port.rsplit(":", 1)
            defanged_host = f"{host.replace('.', '[.]')}:{port}"
        else:
            defanged_host = host_port.replace(".", "[.]")
        return f"{defanged_scheme}://{defanged_host}{path}"

    def _replace_ip(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if is_external_ip(candidate):
            return candidate.replace(".", "[.]")
        return candidate

    result = _URL_RE.sub(_replace_url, text)
    result = _IPV4_RE.sub(_replace_ip, result)
    return result


def summarize_event_action(event: NormalizedEvent) -> str:
    """Generate a concise, defanged one-line summary for a normalized event."""
    eid = event.event_id
    cmd = event.get("CommandLine")
    img = event.get("Image")
    parent = event.get("ParentImage")
    target_file = event.get("TargetFilename")
    dest_ip = event.get("DestinationIp")
    dest_port = event.get("DestinationPort")
    src_ip = event.get("IpAddress")
    target_user = event.get("TargetUserName")
    svc = event.get("ServiceName")
    task = event.get("TaskName")

    if eid in {1, 4688}:
        detail = cmd or img or "process execution"
        if parent and img:
            raw = f"{Path(parent).name} -> {detail}"
        else:
            raw = detail
    elif eid == 3:
        proc_name = Path(img).name if img else "process"
        dest = f"{dest_ip}:{dest_port}" if dest_port else dest_ip
        raw = f"{proc_name} connected to {dest}"
    elif eid == 10:
        src_name = Path(img).name if img else "unknown"
        tgt_name = Path(event.get("TargetImage")).name if event.get("TargetImage") else "target"
        raw = f"ProcessAccess: {src_name} -> {tgt_name}"
    elif eid == 11:
        proc_name = Path(img).name if img else "process"
        raw = f"{proc_name} created file {target_file}"
    elif eid in {4624, 4625}:
        status_label = "Logon success" if eid == 4624 else "Logon failure"
        raw = f"{status_label} for {target_user or 'unknown'} from {src_ip or 'local'}"
    elif eid == 4720:
        raw = f"Created local account {target_user or 'unknown'}"
    elif eid == 4732:
        member = event.get("MemberName") or target_user or "unknown"
        group = event.get("GroupName") or target_user or "group"
        raw = f"Added {member} to group {group}"
    elif eid in {7045, 4697}:
        raw = f"Service '{svc or 'unknown'}' installed ({img or 'no path'})"
    elif eid == 4698:
        raw = f"Scheduled task created: {task or 'unknown'}"
    elif eid in {104, 1102}:
        raw = f"Event log cleared ({event.channel or 'unknown'})"
    elif eid == 4104:
        raw = f"PowerShell script block: {cmd[:100]}" if cmd else "PowerShell script block"
    else:
        raw = cmd or img or target_file or f"Event {eid} on {event.channel}"

    compact = " ".join(raw.split())
    if len(compact) > 140:
        compact = compact[:137] + "..."
    return defang_text(compact)


def build_timeline(
    findings: list[RuleMatch],
    chains: list[CorrelatedChain],
) -> list[TimelineEntry]:
    """Build a deduplicated chronological timeline from detections and chains."""
    seen: set[tuple[str, int, str, int | None, str]] = set()
    entries: list[tuple[tuple[str, int], TimelineEntry]] = []

    def _add_event(ev: NormalizedEvent, source_tag: str) -> None:
        key = (ev.timestamp, ev.event_id, ev.computer, ev.record_id, ev.source_file)
        if key in seen:
            return
        seen.add(key)
        user = ev.get("User") or ev.get("TargetUserName") or "-"
        entry = TimelineEntry(
            timestamp=ev.timestamp or "unknown",
            event_id=ev.event_id,
            computer=ev.computer or "-",
            user=user,
            source=source_tag,
            summary=summarize_event_action(ev),
        )
        entries.append(((ev.timestamp or "", ev.record_id or 0), entry))

    for chain in chains:
        for ev in chain.events:
            _add_event(ev, chain.chain_id)

    for finding in findings:
        _add_event(finding.event, finding.rule_id)

    entries.sort(key=lambda item: item[0])
    return [item[1] for item in entries]


def build_report(
    files_scanned: list[Path],
    events: list[NormalizedEvent],
    findings: list[RuleMatch],
    chains: list[CorrelatedChain],
    parse_errors: list[str] | None = None,
    include_timeline: bool | None = None,
) -> AnalysisReport:
    """Construct the complete AnalysisReport from parsed events and detections."""
    counts = Counter(ev.event_id for ev in events)
    sorted_counts = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    dated = [ev.timestamp for ev in events if ev.timestamp]
    time_range = (min(dated), max(dated)) if dated else None

    should_build_timeline = (
        include_timeline if include_timeline is not None else bool(findings or chains)
    )
    timeline = build_timeline(findings, chains) if should_build_timeline else []

    return AnalysisReport(
        files_scanned=[str(p) for p in files_scanned],
        total_events=len(events),
        time_range=time_range,
        event_id_counts=sorted_counts,
        findings=findings,
        chains=chains,
        timeline=timeline,
        parse_errors=parse_errors or [],
    )


def format_console_report(report: AnalysisReport, show_timeline: bool = True) -> str:
    """Render a structured, plain-text SOC triage summary for terminal output."""
    lines: list[str] = []

    lines.append("EvtxHunter Triage Summary")
    lines.append("-------------------------")
    lines.append(f"Files scanned : {len(report.files_scanned)}")
    lines.append(f"Total events  : {report.total_events}")
    if report.time_range:
        lines.append(f"Time range    : {report.time_range[0]} -> {report.time_range[1]}")
    else:
        lines.append("Time range    : N/A")

    if report.event_id_counts:
        top_ids = ", ".join(
            f"{eid} ({cnt})" for eid, cnt in list(report.event_id_counts.items())[:12]
        )
        lines.append(f"Event IDs     : {top_ids}")

    if report.parse_errors:
        lines.append(f"Parse warnings: {len(report.parse_errors)}")
        for err in report.parse_errors[:5]:
            lines.append(f"  - {defang_text(err)}")

    lines.append("")
    lines.append(f"Correlated Attack Chains ({len(report.chains)})")
    lines.append("--------------------------------")
    if not report.chains:
        lines.append("None detected.")
    else:
        for chain in report.chains:
            lines.append(
                f"[{chain.severity}] {chain.chain_id}: {chain.title} "
                f"({chain.mitre_attack})"
            )
            lines.append(f"  Window : {chain.start_time} -> {chain.end_time}")
            lines.append(f"  Summary: {defang_text(chain.summary)}")

    lines.append("")
    lines.append(f"Detection Findings ({len(report.findings)})")
    lines.append("--------------------------")
    if not report.findings:
        lines.append("None detected.")
    else:
        grouped: dict[str, list[RuleMatch]] = {
            "Critical": [],
            "High": [],
            "Medium": [],
            "Low": [],
        }
        for match in report.findings:
            grouped.setdefault(match.severity, []).append(match)

        for sev in ("Critical", "High", "Medium", "Low"):
            matches = grouped.get(sev, [])
            if not matches:
                continue
            lines.append(f"{sev} ({len(matches)}):")
            for m in matches:
                ev = m.event
                host = ev.computer or "-"
                user = ev.get("User") or ev.get("TargetUserName") or "-"
                lines.append(
                    f"  - [{m.rule_id}] {m.title} | ATT&CK: {m.mitre_attack} | "
                    f"Time: {ev.timestamp or '-'} | EventID: {ev.event_id} | "
                    f"Host: {host} | User: {user}"
                )
                lines.append(f"    Detail: {summarize_event_action(ev)}")

    if show_timeline and report.timeline:
        lines.append("")
        lines.append(f"Chronological Incident Timeline ({len(report.timeline)})")
        lines.append("-------------------------------------")
        for item in report.timeline:
            lines.append(
                f"{item.timestamp} | ID {item.event_id:<4} | {item.computer} | "
                f"{item.user} | [{item.source}] {item.summary}"
            )

    return "\n".join(lines)


def _finding_to_dict(match: RuleMatch) -> dict[str, Any]:
    """Serialize a RuleMatch with defanged matched fields and summary."""
    ev = match.event
    return {
        "rule_id": match.rule_id,
        "title": match.title,
        "severity": match.severity,
        "mitre_attack": match.mitre_attack,
        "description": match.description,
        "timestamp": ev.timestamp,
        "channel": ev.channel,
        "event_id": ev.event_id,
        "computer": ev.computer,
        "record_id": ev.record_id,
        "user": ev.get("User") or ev.get("TargetUserName"),
        "source_file": ev.source_file,
        "matched_fields": {k: defang_text(v) for k, v in match.matched_fields.items()},
        "summary": summarize_event_action(ev),
    }


def _chain_to_dict(chain: CorrelatedChain) -> dict[str, Any]:
    """Serialize a CorrelatedChain with defanged summary."""
    return {
        "chain_id": chain.chain_id,
        "title": chain.title,
        "severity": chain.severity,
        "mitre_attack": chain.mitre_attack,
        "start_time": chain.start_time,
        "end_time": chain.end_time,
        "summary": defang_text(chain.summary),
        "event_count": len(chain.events),
        "events": [
            {
                "timestamp": ev.timestamp,
                "event_id": ev.event_id,
                "computer": ev.computer,
                "record_id": ev.record_id,
                "summary": summarize_event_action(ev),
            }
            for ev in chain.events
        ],
    }


def export_json(report: AnalysisReport, output_path: Path) -> None:
    """Export the full report (metadata, chains, findings, timeline) to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sorted_findings = sorted(
        report.findings,
        key=lambda m: (-SEVERITY_ORDER.get(m.severity, 0), m.event.timestamp),
    )
    payload = {
        "metadata": report.to_dict(),
        "correlated_chains": [_chain_to_dict(c) for c in report.chains],
        "findings": [_finding_to_dict(f) for f in sorted_findings],
        "timeline": [
            {
                "timestamp": entry.timestamp,
                "event_id": entry.event_id,
                "computer": entry.computer,
                "user": entry.user,
                "source": entry.source,
                "summary": entry.summary,
            }
            for entry in report.timeline
        ],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def export_csv(report: AnalysisReport, output_path: Path) -> None:
    """Export findings and correlated chain alerts to CSV with defanged IOCs."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "record_type",
        "id",
        "severity",
        "title",
        "mitre_attack",
        "timestamp",
        "event_id",
        "computer",
        "user",
        "channel",
        "source_file",
        "summary",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()

        for chain in report.chains:
            host = chain.events[0].computer if chain.events else ""
            src_file = chain.events[0].source_file if chain.events else ""
            writer.writerow(
                {
                    "record_type": "chain",
                    "id": chain.chain_id,
                    "severity": chain.severity,
                    "title": chain.title,
                    "mitre_attack": chain.mitre_attack,
                    "timestamp": chain.start_time,
                    "event_id": ",".join(str(e.event_id) for e in chain.events),
                    "computer": host,
                    "user": "",
                    "channel": "",
                    "source_file": src_file,
                    "summary": defang_text(chain.summary),
                }
            )

        sorted_findings = sorted(
            report.findings,
            key=lambda m: (-SEVERITY_ORDER.get(m.severity, 0), m.event.timestamp),
        )
        for match in sorted_findings:
            ev = match.event
            writer.writerow(
                {
                    "record_type": "finding",
                    "id": match.rule_id,
                    "severity": match.severity,
                    "title": match.title,
                    "mitre_attack": match.mitre_attack,
                    "timestamp": ev.timestamp,
                    "event_id": ev.event_id,
                    "computer": ev.computer,
                    "user": ev.get("User") or ev.get("TargetUserName"),
                    "channel": ev.channel,
                    "source_file": ev.source_file,
                    "summary": summarize_event_action(ev),
                }
            )
