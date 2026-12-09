"""Local secret/configuration scanning with redacted evidence."""
from __future__ import annotations

import re
from pathlib import Path

from .core import Finding, iter_files

PATTERNS = (
    ("SEC001", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private-key material in source"),
    ("SEC002", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access-key identifier pattern"),
    ("SEC003", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token pattern"),
    ("SEC004", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b"), "Slack token pattern"),
    ("SEC005", re.compile(r"(?i)\b(?:api[_-]?key|client[_-]?secret|password|access[_-]?token)\b\s*[:=]\s*['\"]([^'\"]{12,})['\"]"), "Potential hard-coded secret assignment"),
)
PLACEHOLDERS = {"change-me", "changeme", "example", "your-secret-here", "replace-me", "placeholder"}


def scan_secrets(target: str | Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_files(target):
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".lock"}:
            continue
        if path.stat().st_size > 2_000_000:
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        for line_number, line in enumerate(content.splitlines(), start=1):
            for rule_id, pattern, title in PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                if match.lastindex and match.group(1).strip().lower() in PLACEHOLDERS:
                    continue
                findings.append(Finding(
                    rule_id, title, "critical" if rule_id in {"SEC001", "SEC002", "SEC003", "SEC004"} else "high",
                    "high", f"{path}:{line_number}: [REDACTED]",
                    "Remove the value from source control, rotate/revoke the exposed credential, and use a secrets manager.",
                    str(path),
                ))
    return findings
