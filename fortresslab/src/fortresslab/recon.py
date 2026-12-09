"""Offline Nmap XML report parser; does not initiate network scans."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


def parse_nmap_xml(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    if source.stat().st_size > 5_000_000:
        raise ValueError("Nmap XML exceeds the 5 MB safety limit")
    raw = source.read_bytes()
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("DTD and entity declarations are not allowed")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Expected an Nmap <nmaprun> document")
    hosts = []
    for host in root.findall("host"):
        addresses = [node.get("addr", "") for node in host.findall("address")]
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            ports.append({
                "protocol": port.get("protocol", ""),
                "port": int(port.get("portid", "0")),
                "service": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
            })
        hosts.append({"addresses": addresses, "open_ports": ports})
    return {
        "scanner": "Nmap XML offline parser",
        "start_time": root.get("startstr", ""),
        "hosts_scanned": len(hosts),
        "hosts": hosts,
        "limitations": "Parses an existing authorized Nmap XML file; performs no discovery or probing.",
    }
