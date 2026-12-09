"""Static cloud/IaC posture checks; no cloud credentials or API calls."""
from __future__ import annotations

import re
from pathlib import Path

from .core import Finding, iter_files

RULES = (
    ("CLOUD001", re.compile(r"0\.0\.0\.0/0"), "Potentially public network ingress", "Review the security-group or firewall rule and restrict source ranges."),
    ("CLOUD002", re.compile(r"(?i)(?:encrypt|encrypted|storage_encrypted)\s*[:=]\s*false"), "Encryption appears disabled", "Enable encryption at rest and verify key-management controls."),
    ("CLOUD003", re.compile(r"(?i)(?:publicly_accessible|public_access|public_read_access)\s*[:=]\s*true"), "Resource appears publicly accessible", "Confirm business need and enforce least-privilege network and identity access."),
    ("CLOUD004", re.compile(r"(?i)privileged\s*:\s*true"), "Privileged container configuration", "Avoid privileged containers; grant only the capabilities the workload requires."),
    ("CLOUD005", re.compile(r"(?i)image\s*:\s*[^\s#]+:latest\b"), "Mutable container image tag", "Pin the image to an immutable digest or controlled version."),
    ("CLOUD006", re.compile(r"(?i)versioning\s*[:=]\s*false"), "Storage versioning appears disabled", "Enable versioning where recovery and retention requirements call for it."),
)


def scan_cloud_files(target: str | Path) -> list[Finding]:
    findings: list[Finding] = []
    suffixes = {".tf", ".tfvars", ".yaml", ".yml", ".json", ".toml", ".hcl"}
    for path in iter_files(target, suffixes=suffixes):
        if path.stat().st_size > 2_000_000:
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        for line_number, line in enumerate(content.splitlines(), start=1):
            for rule_id, pattern, title, recommendation in RULES:
                if pattern.search(line):
                    findings.append(Finding(
                        rule_id, title, "medium", "medium",
                        f"{path}:{line_number}: {line.strip()[:180]}", recommendation, str(path),
                    ))
    return findings
