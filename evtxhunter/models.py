"""Data models for normalized Windows events, rule findings, and correlated chains."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


_INTERNAL_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)


def is_external_ip(value: str) -> bool:
    """Return True if value is a routable non-RFC1918, non-loopback IP address."""
    candidate = value.strip()
    if not candidate:
        return False
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return not any(ip_obj in net for net in _INTERNAL_V4_NETS)
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


SEVERITY_ORDER: dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}

NORMALIZED_FIELDS: tuple[str, ...] = (
    "Image",
    "ParentImage",
    "CommandLine",
    "ParentCommandLine",
    "User",
    "TargetUserName",
    "IpAddress",
    "DestinationIp",
    "DestinationPort",
    "TargetFilename",
    "ServiceName",
    "TaskName",
    "LogonType",
    "Status",
)


@dataclass(slots=True)
class NormalizedEvent:
    """Normalized representation of a Windows Event Log or Sysmon record."""

    timestamp: str
    timestamp_dt: datetime | None
    channel: str
    event_id: int
    computer: str
    record_id: int | None
    source_file: str
    fields: dict[str, str] = field(default_factory=dict)

    def get(self, key: str, default: str = "") -> str:
        """Return a normalized or raw event field value."""
        return self.fields.get(key, default)


@dataclass(slots=True)
class RuleMatch:
    """Single detection hit produced by the behavioral rules engine."""

    rule_id: str
    title: str
    severity: str
    mitre_attack: str
    description: str
    event: NormalizedEvent
    matched_fields: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class CorrelatedChain:
    """Multi-stage intrusion pattern correlated across related events."""

    chain_id: str
    title: str
    severity: str
    mitre_attack: str
    summary: str
    start_time: str
    end_time: str
    events: list[NormalizedEvent] = field(default_factory=list)


@dataclass(slots=True)
class TimelineEntry:
    """Chronological incident timeline row."""

    timestamp: str
    event_id: int
    computer: str
    user: str
    source: str
    summary: str


@dataclass(slots=True)
class AnalysisReport:
    """Aggregated output of a single EvtxHunter triage run."""

    files_scanned: list[str]
    total_events: int
    time_range: tuple[str, str] | None
    event_id_counts: dict[int, int]
    findings: list[RuleMatch]
    chains: list[CorrelatedChain]
    timeline: list[TimelineEntry]
    parse_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize report metadata for structured export."""
        return {
            "files_scanned": self.files_scanned,
            "total_events": self.total_events,
            "time_range": {
                "start": self.time_range[0],
                "end": self.time_range[1],
            }
            if self.time_range
            else None,
            "event_id_counts": {str(k): v for k, v in self.event_id_counts.items()},
            "findings_count": len(self.findings),
            "chains_count": len(self.chains),
            "parse_errors": self.parse_errors,
        }
