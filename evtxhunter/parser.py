"""Cross-platform parser for binary .evtx logs and Windows Event XML files."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from evtxhunter.models import NORMALIZED_FIELDS, NormalizedEvent

try:
    from evtx import PyEvtxParser
except ImportError:  # pragma: no cover - optional in pure-XML test environments
    PyEvtxParser = None  # type: ignore[assignment]


SUPPORTED_EXTENSIONS = {".evtx", ".xml"}
_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", re.IGNORECASE)


def _strip_ns(tag: str) -> str:
    """Remove XML namespace prefix from a tag name."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_timestamp(raw_ts: str) -> tuple[str, datetime | None]:
    """Normalize a Windows event timestamp into UTC ISO-8601 format."""
    value = (raw_ts or "").strip()
    if not value:
        return "", None

    normalized = value.replace("Z", "+00:00")
    # Truncate 7-digit Windows FILETIME fractional seconds to 6 digits for fromisoformat.
    frac_match = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", normalized)
    if frac_match:
        base, frac, tz_part = frac_match.groups()
        frac = frac[:6].ljust(6, "0")
        normalized = f"{base}.{frac}{tz_part}"

    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        iso_str = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return iso_str, dt
    except ValueError:
        return value, None


def _normalize_fields(raw: dict[str, str]) -> dict[str, str]:
    """Ensure all canonical EventData fields are populated from raw aliases."""
    fields = dict(raw)

    def first_non_empty(*keys: str) -> str:
        for key in keys:
            val = fields.get(key, "").strip()
            if val and val != "-":
                return val
        return ""

    if not fields.get("Image"):
        fields["Image"] = first_non_empty("NewProcessName", "SourceImage", "ImagePath", "Application")
    if not fields.get("ParentImage"):
        fields["ParentImage"] = first_non_empty("ParentProcessName")
    if not fields.get("CommandLine"):
        fields["CommandLine"] = first_non_empty("ProcessCommandLine", "ScriptBlockText", "Payload")
    if not fields.get("ParentCommandLine"):
        fields["ParentCommandLine"] = first_non_empty("ParentProcessCommandLine")

    if not fields.get("User"):
        subj_user = first_non_empty("SubjectUserName")
        subj_dom = first_non_empty("SubjectDomainName")
        if subj_user and subj_dom:
            fields["User"] = f"{subj_dom}\\{subj_user}"
        elif subj_user:
            fields["User"] = subj_user

    if not fields.get("TargetUserName"):
        fields["TargetUserName"] = first_non_empty("MemberName", "TargetSid")
    if not fields.get("IpAddress"):
        fields["IpAddress"] = first_non_empty("SourceIp", "ClientAddress")
    if not fields.get("DestinationIp"):
        fields["DestinationIp"] = first_non_empty("DestAddress")
    if not fields.get("DestinationPort"):
        fields["DestinationPort"] = first_non_empty("DestPort")
    if not fields.get("TargetFilename"):
        fields["TargetFilename"] = first_non_empty("TargetObject")
    if not fields.get("ServiceName"):
        fields["ServiceName"] = first_non_empty("Service")
    if not fields.get("TaskName"):
        fields["TaskName"] = first_non_empty("Task")
    if not fields.get("Status"):
        fields["Status"] = first_non_empty("SubStatus")

    for canonical in NORMALIZED_FIELDS:
        fields.setdefault(canonical, "")

    return fields


def parse_event_xml(
    xml_text: str,
    source_file: str = "",
    fallback_timestamp: str = "",
    fallback_record_id: int | None = None,
) -> NormalizedEvent | None:
    """Parse a single Windows <Event> XML string into a NormalizedEvent."""
    cleaned = xml_text.strip()
    if not cleaned:
        return None

    root = ET.fromstring(cleaned)
    return _element_to_event(
        root,
        source_file=source_file,
        fallback_timestamp=fallback_timestamp,
        fallback_record_id=fallback_record_id,
    )


def _element_to_event(
    root: ET.Element,
    source_file: str = "",
    fallback_timestamp: str = "",
    fallback_record_id: int | None = None,
) -> NormalizedEvent | None:
    """Convert an <Event> XML element into a NormalizedEvent."""
    if _strip_ns(root.tag) != "Event":
        return None

    system_el = None
    event_data_el = None
    user_data_el = None

    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "System":
            system_el = child
        elif tag == "EventData":
            event_data_el = child
        elif tag == "UserData":
            user_data_el = child

    raw_ts = fallback_timestamp
    channel = ""
    event_id = 0
    computer = ""
    record_id = fallback_record_id

    if system_el is not None:
        for item in system_el:
            tag = _strip_ns(item.tag)
            if tag == "TimeCreated":
                raw_ts = item.attrib.get("SystemTime", "") or raw_ts
            elif tag == "Channel":
                channel = (item.text or "").strip()
            elif tag == "EventID":
                try:
                    event_id = int((item.text or "0").strip())
                except ValueError:
                    event_id = 0
            elif tag == "Computer":
                computer = (item.text or "").strip()
            elif tag == "EventRecordID":
                try:
                    record_id = int((item.text or "").strip())
                except ValueError:
                    pass

    raw_fields: dict[str, str] = {}
    if event_data_el is not None:
        for data_el in event_data_el:
            if _strip_ns(data_el.tag) == "Data":
                name = data_el.attrib.get("Name", "").strip()
                value = (data_el.text or "").strip()
                if name:
                    raw_fields[name] = value
                elif value and "Data" not in raw_fields:
                    raw_fields["Data"] = value

    if user_data_el is not None:
        for elem in user_data_el.iter():
            tag = _strip_ns(elem.tag)
            if tag != "UserData" and elem.text and elem.text.strip():
                raw_fields.setdefault(tag, elem.text.strip())

    iso_ts, dt = parse_timestamp(raw_ts)
    fields = _normalize_fields(raw_fields)

    return NormalizedEvent(
        timestamp=iso_ts,
        timestamp_dt=dt,
        channel=channel,
        event_id=event_id,
        computer=computer,
        record_id=record_id,
        source_file=source_file,
        fields=fields,
    )


def parse_xml_stream(xml_content: str, source_file: str = "") -> list[NormalizedEvent]:
    """Parse an XML document or concatenated stream of <Event> elements."""
    stripped = xml_content.lstrip("\ufeff \t\r\n")
    if not stripped:
        return []

    # First try parsing as a valid standalone XML document (<Event> or <Events>).
    try:
        root = ET.fromstring(stripped)
        root_tag = _strip_ns(root.tag)
        if root_tag == "Event":
            ev = _element_to_event(root, source_file=source_file)
            return [ev] if ev is not None else []
        if root_tag == "Events":
            events: list[NormalizedEvent] = []
            for child in root:
                if _strip_ns(child.tag) == "Event":
                    ev = _element_to_event(child, source_file=source_file)
                    if ev is not None:
                        events.append(ev)
            return events
    except ET.ParseError:
        pass

    # Fallback: wrap concatenated <Event> blocks (e.g., wevtutil XML output).
    body = _XML_DECL_RE.sub("", stripped)
    wrapped = f"<Events>{body}</Events>"
    root = ET.fromstring(wrapped)
    events = []
    for child in root:
        if _strip_ns(child.tag) == "Event":
            ev = _element_to_event(child, source_file=source_file)
            if ev is not None:
                events.append(ev)
    return events


def parse_evtx_file(file_path: Path) -> tuple[list[NormalizedEvent], list[str]]:
    """Parse a binary .evtx file using PyEvtxParser."""
    if PyEvtxParser is None:
        raise RuntimeError(
            "The 'evtx' package is required to parse binary .evtx files. "
            "Install dependencies via requirements.txt."
        )

    events: list[NormalizedEvent] = []
    errors: list[str] = []
    parser = PyEvtxParser(str(file_path))

    for record in parser.records():
        try:
            xml_data = record.get("data", "")
            rec_id = record.get("event_record_id")
            rec_ts = str(record.get("timestamp", "") or "")
            ev = parse_event_xml(
                xml_data,
                source_file=str(file_path),
                fallback_timestamp=rec_ts,
                fallback_record_id=int(rec_id) if rec_id is not None else None,
            )
            if ev is not None:
                events.append(ev)
        except Exception as exc:  # pragma: no cover - defensive per-record isolation
            errors.append(f"{file_path.name} record error: {exc}")

    return events, errors


def parse_xml_file(file_path: Path) -> tuple[list[NormalizedEvent], list[str]]:
    """Parse a Windows Event XML file."""
    content = file_path.read_text(encoding="utf-8", errors="replace")
    events = parse_xml_stream(content, source_file=str(file_path))
    return events, []


def collect_target_files(target: Path, recursive: bool = True) -> list[Path]:
    """Collect .evtx and .xml files from a file path or directory."""
    if target.is_file():
        return [target]
    if not target.is_dir():
        return []

    iterator: Iterable[Path] = target.rglob("*") if recursive else target.glob("*")
    files = [
        p for p in iterator
        if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
    ]
    return sorted(files)


def parse_targets(files: list[Path]) -> tuple[list[NormalizedEvent], list[str]]:
    """Parse a list of .evtx and .xml files and return chronologically sorted events."""
    all_events: list[NormalizedEvent] = []
    all_errors: list[str] = []

    for file_path in files:
        suffix = file_path.suffix.lower()
        try:
            if suffix == ".evtx":
                evs, errs = parse_evtx_file(file_path)
            elif suffix == ".xml":
                evs, errs = parse_xml_file(file_path)
            else:
                all_errors.append(f"Unsupported file extension: {file_path}")
                continue
            all_events.extend(evs)
            all_errors.extend(errs)
        except Exception as exc:
            all_errors.append(f"Failed to parse {file_path}: {exc}")

    all_events.sort(
        key=lambda e: (
            e.timestamp_dt or datetime.min.replace(tzinfo=timezone.utc),
            e.record_id or 0,
        )
    )
    return all_events, all_errors
