"""Passive web-response header auditor; accepts captured metadata, not a target URL to scan."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .core import Finding


def audit_response(snapshot: dict[str, Any]) -> list[Finding]:
    raw_url = str(snapshot.get("url", ""))
    parsed = urlsplit(raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Snapshot requires an absolute HTTP(S) url")
    raw_headers = snapshot.get("headers", {})
    if not isinstance(raw_headers, dict):
        raise ValueError("headers must be an object")
    headers = {str(key).lower(): str(value) for key, value in raw_headers.items()}
    findings: list[Finding] = []
    secure = parsed.scheme == "https"
    if not secure:
        findings.append(Finding("WEB001", "Page is served over HTTP", "high", "high", raw_url,
                                "Serve the page over HTTPS and redirect HTTP to HTTPS."))
    elif "strict-transport-security" not in headers:
        findings.append(Finding("WEB002", "HSTS header is missing", "medium", "high", raw_url,
                                "Set Strict-Transport-Security after confirming HTTPS is correctly deployed."))
    required = (
        ("content-security-policy", "WEB003", "Content Security Policy is missing"),
        ("x-content-type-options", "WEB004", "MIME-sniffing protection is missing"),
        ("referrer-policy", "WEB005", "Referrer-Policy is missing"),
    )
    for header, rule_id, title in required:
        if header not in headers:
            findings.append(Finding(rule_id, title, "low", "high", f"Missing response header: {header}",
                                    f"Review and configure {header} for the application's needs."))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", "").lower():
        findings.append(Finding("WEB006", "Clickjacking protection is not evident", "medium", "medium", raw_url,
                                "Set CSP frame-ancestors or an appropriate X-Frame-Options policy."))
    cookies = snapshot.get("set_cookie", [])
    if isinstance(cookies, str):
        cookies = [cookies]
    if not isinstance(cookies, list):
        raise ValueError("set_cookie must be a string or list")
    for cookie in cookies:
        text = str(cookie).lower()
        if secure and "secure" not in text:
            findings.append(Finding("WEB007", "HTTPS cookie lacks Secure attribute", "medium", "high", str(cookie)[:120],
                                    "Add the Secure attribute to cookies that must only travel over HTTPS."))
        if "httponly" not in text:
            findings.append(Finding("WEB008", "Cookie lacks HttpOnly attribute", "low", "high", str(cookie)[:120],
                                    "Add HttpOnly where browser JavaScript does not need access to the cookie."))
        if "samesite" not in text:
            findings.append(Finding("WEB009", "Cookie lacks an explicit SameSite attribute", "low", "medium", str(cookie)[:120],
                                    "Choose an appropriate SameSite policy and test cross-site flows."))
    return findings
