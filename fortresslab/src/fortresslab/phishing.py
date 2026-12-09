"""Offline phishing URL and email-content indicators; never fetches links."""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "lnkd.in"}
SUSPICIOUS_TERMS = (
    "verify account", "password expires", "urgent action", "wire transfer",
    "gift card", "confirm credentials", "payment failed",
)
URL_RE = re.compile(r"https?://[^\s<>\]\[(){}\"']+", re.IGNORECASE)


def analyze_message(payload: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(payload, str):
        body, subject, raw_url = payload, "", ""
    else:
        body = str(payload.get("body", ""))
        subject = str(payload.get("subject", ""))
        raw_url = str(payload.get("url", ""))
    combined = (subject + " " + body).lower()
    urls = [raw_url] if raw_url else URL_RE.findall(body)
    signals: list[str] = []
    score = 0
    for term in SUSPICIOUS_TERMS:
        if term in combined:
            signals.append(f"urgency_or_credential_language:{term}")
            score += 10
    for raw in urls[:20]:
        try:
            parsed = urlsplit(raw.strip(".,;!?:"))
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                signals.append("malformed_or_hostless_url")
                score += 15
                continue
            if parsed.scheme != "https":
                signals.append(f"non_https_url:{host}")
                score += 10
            if parsed.username is not None or parsed.password is not None:
                signals.append(f"url_contains_userinfo:{host}")
                score += 20
            try:
                ipaddress.ip_address(host)
                signals.append(f"ip_literal_host:{host}")
                score += 20
            except ValueError:
                pass
            if host.startswith("xn--") or ".xn--" in host:
                signals.append(f"punycode_hostname:{host}")
                score += 15
            if host in SHORTENERS:
                signals.append(f"shortened_url:{host}")
                score += 10
            if len(host.split(".")) >= 5:
                signals.append(f"deeply_nested_hostname:{host}")
                score += 10
            if parsed.port not in (None, 80, 443):
                signals.append(f"nonstandard_port:{host}")
                score += 10
        except ValueError:
            signals.append("invalid_url_syntax")
            score += 10
    score = min(100, score)
    return {
        "risk_score": score,
        "verdict": "HIGH_RISK_REVIEW" if score >= 50 else "REVIEW" if score >= 20 else "LOW_SIGNAL",
        "signals": sorted(set(signals)),
        "urls_analyzed": min(len(urls), 20),
        "network_access": "none; URLs were not opened, resolved or reputation-checked",
        "warning": "Heuristic screening only. Inspect message headers and sender authentication before deciding.",
    }
