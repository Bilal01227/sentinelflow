"""Shared data structures and safe file-handling helpers for FortressLab."""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from collections.abc import Iterable
from typing import Any

IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "dist", "build",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage",
}


@dataclass(frozen=True)
class Finding:
    """A deterministic finding with explicit evidence and a human action."""

    finding_id: str
    title: str
    severity: str
    confidence: str
    evidence: str
    recommendation: str
    source: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def finite_number(value: Any, name: str) -> float:
    """Convert a value to a finite float or raise a useful validation error."""
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not math.isfinite(result):
        raise ValueError(f"{name} must be finite")
    return result


def load_json(path: str | Path) -> Any:
    source = Path(path)
    if source.stat().st_size > 10_000_000:
        raise ValueError("Input JSON exceeds the 10 MB safety limit")
    with source.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_jsonl(path: str | Path, *, max_line_bytes: int = 1_000_000) -> list[dict[str, Any]]:
    """Load bounded JSONL records; malformed lines fail with their line number."""
    source = Path(path)
    if source.stat().st_size > 50_000_000:
        raise ValueError("Input JSONL exceeds the 50 MB safety limit")
    rows: list[dict[str, Any]] = []
    with source.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            if len(line.encode("utf-8")) > max_line_bytes:
                raise ValueError(f"JSONL line {line_number} exceeds the size limit")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}: {exc.msg}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"JSONL line {line_number} must be an object")
            rows.append(row)
    return rows


def write_json(path: str | Path, payload: Any) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    temporary.replace(destination)


def iter_files(target: str | Path, *, suffixes: Iterable[str] | None = None) -> list[Path]:
    """Return stable, bounded file candidates without following symlink files."""
    root = Path(target).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"Target does not exist: {root}")
    allowed = {item.lower() for item in suffixes} if suffixes else None
    if root.is_file():
        candidates = [root]
    elif root.is_dir():
        candidates = []
        for current in root.rglob("*"):
            if any(part in IGNORED_DIRS for part in current.parts):
                continue
            if current.is_file() and not current.is_symlink():
                candidates.append(current)
    else:
        raise ValueError("Target must be a regular file or directory")
    return sorted(
        (item for item in candidates if allowed is None or item.suffix.lower() in allowed),
        key=lambda item: str(item).casefold(),
    )


def findings_payload(
    findings: list[Finding], *, tool: str, metadata: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "tool": tool,
        "finding_count": len(findings),
        "findings": [item.to_dict() for item in findings],
        "metadata": metadata or {},
        "disclaimer": "Decision support only. Review findings and validate in the target environment.",
    }


def result_payload(tool: str, results: list[dict[str, Any]], **metadata: Any) -> dict[str, Any]:
    return {"tool": tool, "count": len(results), "results": results, "metadata": metadata}
