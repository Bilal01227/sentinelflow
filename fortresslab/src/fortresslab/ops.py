"""Read-only IT operations log triage and runbook suggestions."""
from __future__ import annotations

from typing import Any

RULES = (
    ("OPS001", ("out of memory", "oom", "memory exhausted"), "Memory pressure", "Check memory graphs, recent deploys and process memory growth; scale only after confirming root cause."),
    ("OPS002", ("no space left", "disk full", "filesystem full"), "Disk capacity pressure", "Identify large files and retention policies; do not delete data before checking ownership and backups."),
    ("OPS003", ("database connection pool", "too many connections"), "Database connection saturation", "Inspect pool limits, query duration and connection leaks; preserve database availability controls."),
    ("OPS004", ("timeout", "timed out", "deadline exceeded"), "Service timeout", "Compare dependency latency, queue depth and recent changes; validate retry and timeout budgets."),
    ("OPS005", ("permission denied", "access denied"), "Authorization or filesystem permission failure", "Verify the service identity and intended least-privilege access; avoid broad chmod/chown changes."),
    ("OPS006", ("http 500", "http 502", "http 503", "http 504"), "HTTP server error", "Inspect application and upstream logs, health checks and deployment status."),
)


def triage_logs(records: list[dict[str, Any] | str]) -> list[dict[str, Any]]:
    results = []
    for index, record in enumerate(records, start=1):
        message = str(record.get("message", "") if isinstance(record, dict) else record)
        lowered = message.lower()
        for rule_id, needles, title, recommendation in RULES:
            if any(needle in lowered for needle in needles):
                results.append({
                    "record": index, "rule_id": rule_id, "title": title,
                    "recommendation": recommendation, "evidence": message[:240],
                    "action_mode": "advisory_only_no_commands_executed",
                })
                break
    return results
