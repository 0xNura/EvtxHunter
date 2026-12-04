"""Sigma-inspired behavioral detection rules engine for normalized Windows events."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from evtxhunter.models import SEVERITY_ORDER, NormalizedEvent, RuleMatch, is_external_ip


def get_default_rules_path() -> Path:
    """Resolve the default_rules.json path in source or PyInstaller frozen builds."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "rules" / "default_rules.json"  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent / "rules" / "default_rules.json"


def _compile_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Validate a rule entry and precompile regex conditions."""
    compiled = dict(rule)
    severity = compiled.get("severity", "Medium")
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"Invalid severity '{severity}' in rule {compiled.get('id', '<unknown>')}")

    raw_conditions = compiled.get("conditions", {})
    groups = raw_conditions if isinstance(raw_conditions, list) else [raw_conditions]
    compiled_groups: list[dict[str, dict[str, Any]]] = []

    for group in groups:
        compiled_group: dict[str, dict[str, Any]] = {}
        for field_name, ops in group.items():
            ops_copy = dict(ops)
            if "regex" in ops_copy:
                patterns = ops_copy["regex"]
                if isinstance(patterns, str):
                    patterns = [patterns]
                ops_copy["_compiled_regex"] = [re.compile(p, re.IGNORECASE) for p in patterns]
            compiled_group[field_name] = ops_copy
        compiled_groups.append(compiled_group)

    compiled["_compiled_groups"] = compiled_groups
    compiled["event_ids_set"] = {int(eid) for eid in compiled.get("event_ids", [])}
    return compiled


def load_rules(rules_path: Path | None = None) -> list[dict[str, Any]]:
    """Load and compile detection rules from JSON."""
    target_path = rules_path or get_default_rules_path()
    data = json.loads(target_path.read_text(encoding="utf-8"))
    raw_rules = data.get("rules", data) if isinstance(data, dict) else data
    if not isinstance(raw_rules, list):
        raise ValueError(f"Expected a list of rules in {target_path}")
    return [_compile_rule(r) for r in raw_rules]


def _get_field_value(event: NormalizedEvent, field_name: str) -> str:
    """Resolve a field from NormalizedEvent attributes or event.fields."""
    if field_name == "Channel":
        return event.channel
    if field_name == "Computer":
        return event.computer
    return event.fields.get(field_name, "")


def _match_field_ops(value: str, ops: dict[str, Any]) -> bool:
    """Evaluate all operators defined for a single event field."""
    val_lower = value.lower()

    not_contains = ops.get("not_contains")
    if not_contains:
        exclusions = [not_contains] if isinstance(not_contains, str) else not_contains
        if any(exc.lower() in val_lower for exc in exclusions):
            return False

    if ops.get("not_private_ip"):
        if not is_external_ip(value):
            return False

    if "equals" in ops:
        targets = ops["equals"]
        if isinstance(targets, str):
            targets = [targets]
        if not any(val_lower == t.lower() for t in targets):
            return False

    if "endswith" in ops:
        suffixes = ops["endswith"]
        if isinstance(suffixes, str):
            suffixes = [suffixes]
        if not any(val_lower.endswith(s.lower()) for s in suffixes):
            return False

    if "contains_all" in ops:
        terms = ops["contains_all"]
        if not all(term.lower() in val_lower for term in terms):
            return False

    if "contains_any" in ops:
        terms = ops["contains_any"]
        if not any(term.lower() in val_lower for term in terms):
            return False

    if "_compiled_regex" in ops:
        patterns = ops["_compiled_regex"]
        if not any(pat.search(value) for pat in patterns):
            return False

    return True


def _match_rule(event: NormalizedEvent, rule: dict[str, Any]) -> dict[str, str] | None:
    """Return matched field values if the event satisfies the rule, else None."""
    event_ids: set[int] = rule["event_ids_set"]
    if event_ids and event.event_id not in event_ids:
        return None

    for group in rule["_compiled_groups"]:
        matched_fields: dict[str, str] = {}
        group_matched = True
        for field_name, ops in group.items():
            value = _get_field_value(event, field_name)
            if not _match_field_ops(value, ops):
                group_matched = False
                break
            if value:
                matched_fields[field_name] = value
        if group_matched:
            return matched_fields

    return None


def evaluate_events(
    events: list[NormalizedEvent],
    rules: list[dict[str, Any]],
    min_severity: str = "Low",
) -> list[RuleMatch]:
    """Run all rules against normalized events, filtering by minimum severity."""
    if min_severity not in SEVERITY_ORDER:
        raise ValueError(f"Unsupported min_severity: {min_severity}")

    min_rank = SEVERITY_ORDER[min_severity]
    active_rules = [r for r in rules if SEVERITY_ORDER[r.get("severity", "Medium")] >= min_rank]
    findings: list[RuleMatch] = []

    for event in events:
        for rule in active_rules:
            matched_fields = _match_rule(event, rule)
            if matched_fields is not None:
                findings.append(
                    RuleMatch(
                        rule_id=rule["id"],
                        title=rule["title"],
                        severity=rule["severity"],
                        mitre_attack=rule.get("mitre_attack", ""),
                        description=rule.get("description", ""),
                        event=event,
                        matched_fields=matched_fields,
                    )
                )

    return findings
