"""Evidence tracker for a lightweight security baseline; not a certification tool."""
from __future__ import annotations

from typing import Any

DEFAULT_CONTROLS = (
    ("GRC001", "Asset inventory is maintained"),
    ("GRC002", "Privileged access uses MFA"),
    ("GRC003", "Security patches are tracked and applied"),
    ("GRC004", "Backups are protected and restoration is tested"),
    ("GRC005", "Security-relevant logs are collected and reviewed"),
    ("GRC006", "Data at rest and in transit is protected"),
    ("GRC007", "Joiner/mover/leaver access is reviewed"),
    ("GRC008", "Incident response responsibilities are documented and exercised"),
)


def assess_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    supplied = payload.get("controls", {})
    if not isinstance(supplied, dict):
        raise ValueError("controls must be an object keyed by control ID")
    results = []
    for control_id, title in DEFAULT_CONTROLS:
        entry = supplied.get(control_id, {})
        if isinstance(entry, str):
            entry = {"evidence": entry}
        if not isinstance(entry, dict):
            raise ValueError(f"{control_id} evidence entry must be an object or string")
        evidence = str(entry.get("evidence", "")).strip()
        owner = str(entry.get("owner", "")).strip()
        status = "EVIDENCE_RECORDED_REVIEW_REQUIRED" if evidence else "GAP_NO_EVIDENCE_RECORDED"
        results.append({"control_id": control_id, "control": title, "status": status,
                        "evidence": evidence, "owner": owner})
    return {
        "assessment_name": str(payload.get("assessment_name", "Security baseline evidence review")),
        "control_count": len(results),
        "evidence_recorded": sum(item["evidence"] != "" for item in results),
        "controls": results,
        "warning": "Evidence presence is not proof of control effectiveness, regulatory compliance or certification. A competent reviewer must validate each item.",
    }
