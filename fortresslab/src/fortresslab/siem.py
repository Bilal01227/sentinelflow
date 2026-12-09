"""Mini-SIEM event triage with bounded, deterministic correlation rules."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from .core import Finding

FAILED_EVENTS = {"failed_login", "authentication_failed", "login_failure", "ssh_failed"}
CRITICAL_EVENTS = {
    "privilege_escalation": ("SIEM002", "Privilege escalation event", "high"),
    "malware_detected": ("SIEM003", "Malware detection event", "critical"),
    "suspicious_process": ("SIEM004", "Suspicious process event", "high"),
}


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Each SIEM event requires an ISO-8601 timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def analyze_events(
    events: list[dict[str, Any]], *, threshold: int = 5, window_minutes: int = 5
) -> list[Finding]:
    if not 2 <= threshold <= 1000:
        raise ValueError("threshold must be between 2 and 1000")
    if not 1 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be between 1 and 1440")
    parsed = []
    for index, event in enumerate(events):
        timestamp = _parse_timestamp(event.get("timestamp"))
        event_type = str(event.get("event_type", "unknown")).strip().lower()
        parsed.append((timestamp, event_type, str(event.get("source_ip", "unknown")), index, event))
    parsed.sort(key=lambda item: (item[0], item[3]))
    findings: list[Finding] = []
    by_source: dict[str, list[datetime]] = defaultdict(list)
    for timestamp, event_type, source_ip, _index, _event in parsed:
        if event_type in FAILED_EVENTS and source_ip != "unknown":
            by_source[source_ip].append(timestamp)
        if event_type in CRITICAL_EVENTS:
            rule_id, title, severity = CRITICAL_EVENTS[event_type]
            findings.append(Finding(
                rule_id, title, severity, "high",
                f"event_type={event_type}; source_ip={source_ip}; timestamp={timestamp.isoformat()}",
                "Validate the event with endpoint and identity telemetry; follow the approved incident-response playbook.",
            ))
    window = timedelta(minutes=window_minutes)
    for source_ip, times in sorted(by_source.items()):
        left = 0
        for right, current in enumerate(times):
            while current - times[left] > window:
                left += 1
            count = right - left + 1
            if count >= threshold and (right == len(times) - 1 or current - times[right + 1] <= window):
                burst_end = right
                while burst_end + 1 < len(times) and times[burst_end + 1] - times[left] <= window:
                    burst_end += 1
                burst_count = burst_end - left + 1
                findings.append(Finding(
                    "SIEM001", "Failed-login burst from one source", "high", "medium",
                    f"source_ip={source_ip}; failed_logins={burst_count}; window_minutes={window_minutes}",
                    "Check the account, source reputation, MFA telemetry and rate-limit controls; do not block automatically.",
                ))
                break
    return findings
