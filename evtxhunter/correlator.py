"""Multi-stage attack chain correlator for normalized Windows events."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from evtxhunter.models import SEVERITY_ORDER, CorrelatedChain, NormalizedEvent


_BRUTE_FORCE_MIN_FAILURES = 5
_BRUTE_FORCE_WINDOW = timedelta(minutes=10)
_DROPPER_WINDOW = timedelta(minutes=15)
_PRIVILEGED_GROUPS = {"administrators", "remote desktop users", "backup operators", "account operators"}


def _event_time(event: NormalizedEvent) -> datetime:
    """Return event UTC datetime or datetime.min if missing."""
    return event.timestamp_dt or datetime.min.replace(tzinfo=timezone.utc)


def _correlate_brute_force(events: list[NormalizedEvent]) -> list[CorrelatedChain]:
    """Detect >=5 EventID 4625 failures within 10 minutes followed by EventID 4624 from the same IP."""
    failures_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    successes_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)

    for ev in events:
        ip = ev.get("IpAddress").strip()
        if not ip or ip in {"-", "::1", "127.0.0.1"}:
            continue
        if ev.event_id == 4625:
            failures_by_ip[ip].append(ev)
        elif ev.event_id == 4624:
            successes_by_ip[ip].append(ev)

    chains: list[CorrelatedChain] = []
    for ip, fails in failures_by_ip.items():
        if len(fails) < _BRUTE_FORCE_MIN_FAILURES:
            continue
        successes = successes_by_ip.get(ip, [])
        if not successes:
            continue

        fails.sort(key=_event_time)
        successes.sort(key=_event_time)

        # Find a sliding window of >= 5 failures within 10 minutes followed by a 4624.
        matched = False
        for i in range(len(fails) - _BRUTE_FORCE_MIN_FAILURES + 1):
            window_start = _event_time(fails[i])
            burst = [
                f for f in fails[i:]
                if _event_time(f) - window_start <= _BRUTE_FORCE_WINDOW
            ]
            if len(burst) < _BRUTE_FORCE_MIN_FAILURES:
                continue

            last_fail_time = _event_time(burst[-1])
            for succ in successes:
                succ_time = _event_time(succ)
                if succ_time >= last_fail_time and succ_time - window_start <= timedelta(minutes=30):
                    chain_events = [*burst, succ]
                    target_user = succ.get("TargetUserName") or "unknown"
                    chains.append(
                        CorrelatedChain(
                            chain_id="CHAIN-001",
                            title="Brute-Force Followed by Successful Logon",
                            severity="Critical",
                            mitre_attack="Credential Access",
                            summary=(
                                f"{len(burst)} failed logons (4625) from {ip} within 10m "
                                f"followed by successful logon (4624) for '{target_user}'."
                            ),
                            start_time=burst[0].timestamp,
                            end_time=succ.timestamp,
                            events=chain_events,
                        )
                    )
                    matched = True
                    break
            if matched:
                break

    return chains


def _correlate_dropper_exec_c2(events: list[NormalizedEvent]) -> list[CorrelatedChain]:
    """Detect Sysmon 11 file drop -> 1/4688 execution -> Sysmon 3 outbound connection."""
    drops = [e for e in events if e.event_id == 11 and e.get("TargetFilename")]
    execs = [e for e in events if e.event_id in {1, 4688} and e.get("Image")]
    conns = [e for e in events if e.event_id == 3 and e.get("Image") and e.get("DestinationIp")]

    chains: list[CorrelatedChain] = []
    seen_keys: set[tuple[str, str]] = set()

    for drop in drops:
        dropped_path = drop.get("TargetFilename").strip()
        dropped_lower = dropped_path.lower()
        drop_time = _event_time(drop)

        for proc in execs:
            proc_time = _event_time(proc)
            if proc_time < drop_time or proc_time - drop_time > _DROPPER_WINDOW:
                continue

            proc_image = proc.get("Image").strip()
            proc_cmd = proc.get("CommandLine").strip()
            if proc_image.lower() != dropped_lower and dropped_lower not in proc_cmd.lower():
                continue

            proc_guid = proc.get("ProcessGuid").strip()
            for conn in conns:
                conn_time = _event_time(conn)
                if conn_time < proc_time or conn_time - proc_time > _DROPPER_WINDOW:
                    continue

                conn_guid = conn.get("ProcessGuid").strip()
                conn_image = conn.get("Image").strip()
                same_proc = (
                    (proc_guid and conn_guid and proc_guid == conn_guid)
                    or conn_image.lower() == proc_image.lower()
                )
                if not same_proc:
                    continue

                dedup_key = (dropped_lower, conn.get("DestinationIp"))
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                dest_ip = conn.get("DestinationIp")
                dest_port = conn.get("DestinationPort")
                dest_str = f"{dest_ip}:{dest_port}" if dest_port else dest_ip
                chains.append(
                    CorrelatedChain(
                        chain_id="CHAIN-002",
                        title="Dropper -> Execution -> Network Connection Chain",
                        severity="Critical",
                        mitre_attack="Execution",
                        summary=(
                            f"File '{dropped_path}' created (ID 11), executed via "
                            f"'{proc_image}' (ID {proc.event_id}), and initiated outbound "
                            f"connection to {dest_str} (ID 3)."
                        ),
                        start_time=drop.timestamp,
                        end_time=conn.timestamp,
                        events=[drop, proc, conn],
                    )
                )
                break

    return chains


def _extract_4732_member_and_group(event: NormalizedEvent) -> tuple[str, str]:
    """Extract (member_account, group_name) from EventID 4732 fields."""
    member = event.get("MemberName").strip()
    group = event.get("GroupName").strip()
    target = event.get("TargetUserName").strip()

    if member and not group and target:
        group = target
    elif group and not member and target:
        member = target
    elif not member and not group:
        member = target

    # Normalize CN=user,CN=Users,... or DOMAIN\user down to account token match.
    if member.upper().startswith("CN="):
        member = member.split(",", 1)[0][3:].strip()
    if "\\" in member:
        member = member.split("\\", 1)[1].strip()

    return member, group


def _correlate_account_escalation(events: list[NormalizedEvent]) -> list[CorrelatedChain]:
    """Detect EventID 4720 account creation followed by EventID 4732 group addition."""
    created = [e for e in events if e.event_id == 4720 and e.get("TargetUserName")]
    group_adds = [e for e in events if e.event_id == 4732]

    chains: list[CorrelatedChain] = []
    for acct_ev in created:
        acct_name = acct_ev.get("TargetUserName").strip()
        if acct_name.endswith("$"):
            continue
        acct_lower = acct_name.lower()
        acct_time = _event_time(acct_ev)

        for grp_ev in group_adds:
            if _event_time(grp_ev) < acct_time:
                continue
            member, group = _extract_4732_member_and_group(grp_ev)
            if not member:
                continue
            if member.lower() != acct_lower and acct_lower not in member.lower():
                continue

            if group and group.lower() not in _PRIVILEGED_GROUPS:
                continue

            group_label = group or "privileged local group"
            chains.append(
                CorrelatedChain(
                    chain_id="CHAIN-003",
                    title="Account Creation -> Admin Group Escalation",
                    severity="High",
                    mitre_attack="Privilege Escalation",
                    summary=(
                        f"Local account '{acct_name}' created (4720) and added to "
                        f"'{group_label}' (4732)."
                    ),
                    start_time=acct_ev.timestamp,
                    end_time=grp_ev.timestamp,
                    events=[acct_ev, grp_ev],
                )
            )
            break

    return chains


def correlate_events(
    events: list[NormalizedEvent],
    min_severity: str = "Low",
) -> list[CorrelatedChain]:
    """Run all multi-stage correlation analyzers on chronologically sorted events."""
    sorted_events = sorted(events, key=lambda e: (_event_time(e), e.record_id or 0))
    chains = [
        *_correlate_brute_force(sorted_events),
        *_correlate_dropper_exec_c2(sorted_events),
        *_correlate_account_escalation(sorted_events),
    ]

    min_rank = SEVERITY_ORDER.get(min_severity, 1)
    return [c for c in chains if SEVERITY_ORDER.get(c.severity, 1) >= min_rank]
