"""Command-line entry point for the ten FortressLab utilities."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .cloud import scan_cloud_files
from .core import findings_payload, load_json, load_jsonl, write_json
from .devsecops import scan_secrets
from .explain import explain_linear_model
from .fraud import score_transactions
from .grc import assess_evidence
from .ops import triage_logs
from .phishing import analyze_message
from .recon import parse_nmap_xml
from .siem import analyze_events
from .webaudit import audit_response


def _load_rows(path: str) -> list[dict[str, Any]]:
    return load_jsonl(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fortresslab", description="Local-first security and risk-analysis toolkit")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("fraud", "siem", "phishing", "web-audit", "ops"):
        item = sub.add_parser(command)
        item.add_argument("--input", required=True)
        item.add_argument("--output", default="artifacts/fortresslab.json")
    for command in ("explain", "recon", "grc"):
        item = sub.add_parser(command)
        item.add_argument("--input", required=True)
        item.add_argument("--output", default="artifacts/fortresslab.json")
    for command in ("cloud", "devsecops"):
        item = sub.add_parser(command)
        item.add_argument("--path", required=True)
        item.add_argument("--output", default="artifacts/fortresslab.json")
    args = parser.parse_args(argv)

    if args.command == "fraud":
        payload = {"tool": "fraud-triage", "results": score_transactions(_load_rows(args.input))}
    elif args.command == "explain":
        payload = {"tool": "explainable-linear-model", "result": explain_linear_model(load_json(args.input))}
    elif args.command == "cloud":
        payload = findings_payload(scan_cloud_files(args.path), tool="cloud-posture-static-checks")
    elif args.command == "siem":
        payload = findings_payload(analyze_events(_load_rows(args.input)), tool="mini-siem")
    elif args.command == "phishing":
        data = load_json(args.input)
        if not isinstance(data, (dict, str)):
            raise ValueError("Phishing input must be a JSON object or string")
        payload = {"tool": "offline-phishing-triage", "result": analyze_message(data)}
    elif args.command == "web-audit":
        data = load_json(args.input)
        if not isinstance(data, dict):
            raise ValueError("Web-audit input must be a JSON object")
        payload = findings_payload(audit_response(data), tool="passive-web-header-audit")
    elif args.command == "devsecops":
        payload = findings_payload(scan_secrets(args.path), tool="local-secret-scan")
    elif args.command == "recon":
        payload = {"tool": "offline-nmap-xml-parser", **parse_nmap_xml(args.input)}
    elif args.command == "ops":
        payload = {"tool": "read-only-it-ops-triage", "results": triage_logs(load_jsonl(args.input))}
    else:
        data = load_json(args.input)
        if not isinstance(data, dict):
            raise ValueError("GRC input must be a JSON object")
        payload = {"tool": "grc-evidence-tracker", "result": assess_evidence(data)}

    write_json(args.output, payload)
    print(json.dumps({
        "tool": payload.get("tool"),
        "output": str(Path(args.output)),
        "finding_count": payload.get("finding_count", payload.get("count", len(payload.get("results", [])))),
    }, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"fortresslab: error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
