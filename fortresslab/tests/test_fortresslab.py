from __future__ import annotations

import json

import pytest

from fortresslab.cli import main as cli_main
from fortresslab.cloud import scan_cloud_files
from fortresslab.core import finite_number, iter_files, load_jsonl, write_json
from fortresslab.devsecops import scan_secrets
from fortresslab.explain import explain_linear_model
from fortresslab.fraud import score_transaction
from fortresslab.grc import assess_evidence
from fortresslab.ops import triage_logs
from fortresslab.phishing import analyze_message
from fortresslab.recon import parse_nmap_xml
from fortresslab.siem import analyze_events
from fortresslab.webaudit import audit_response


def test_helpers_and_bounded_jsonl(tmp_path):
    assert finite_number("1.25", "amount") == 1.25
    with pytest.raises(ValueError):
        finite_number("nan", "amount")
    output = tmp_path / "nested" / "out.json"
    write_json(output, {"ok": True})
    assert json.loads(output.read_text()) == {"ok": True}
    source = tmp_path / "rows.jsonl"
    source.write_text('{"x":1}\n', encoding="utf-8")
    assert load_jsonl(source) == [{"x": 1}]
    source.write_text("[]\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_jsonl(source)


def test_iter_files_skips_dependency_directories(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "src" / "main.tf").write_text("ok")
    (tmp_path / "node_modules" / "ignored.tf").write_text("bad")
    assert [p.name for p in iter_files(tmp_path, suffixes={".tf"})] == ["main.tf"]


def test_transaction_fraud_scoring_is_explainable():
    row = {"amount": 9000, "new_device": True, "failed_attempts_24h": 7}
    result = score_transaction(row)
    assert result["risk_score"] == 45
    assert len(result["signals"]) == 3
    assert result["model_type"].startswith("transparent_rules")
    with pytest.raises(ValueError):
        score_transaction({"amount": -1})


def test_linear_explanation_matches_feature_contributions():
    result = explain_linear_model({
        "intercept": -1,
        "weights": {"amount": 0.01, "new_device": 1},
        "features": {"amount": 20, "new_device": 1},
    })
    assert result["linear_score"] == pytest.approx(0.2)
    assert result["contributions"][0]["feature"] == "new_device"
    with pytest.raises(ValueError):
        explain_linear_model({"weights": {"a": 1}, "features": {"unknown": 2}})


def test_cloud_scanner_finds_configuration_risks(tmp_path):
    (tmp_path / "main.tf").write_text(
        'cidr = "0.0.0.0/0"\nencrypted = false\npublicly_accessible = true\n'
    )
    findings = scan_cloud_files(tmp_path)
    assert {item.finding_id for item in findings} == {"CLOUD001", "CLOUD002", "CLOUD003"}


def test_siem_detects_failed_login_burst_and_privilege_event():
    events = [
        {"timestamp": f"2026-12-09T10:0{i}:00Z", "event_type": "failed_login", "source_ip": "203.0.113.1"}
        for i in range(5)
    ]
    events.append({
        "timestamp": "2026-12-09T10:06:00Z",
        "event_type": "privilege_escalation",
        "source_ip": "203.0.113.2",
    })
    assert {f.finding_id for f in analyze_events(events)} == {"SIEM001", "SIEM002"}


def test_phishing_analyzer_does_not_make_network_requests():
    result = analyze_message({
        "subject": "Urgent action",
        "body": "Verify account now https://bit.ly/login",
    })
    assert result["risk_score"] >= 20
    assert result["network_access"].startswith("none")
    assert any("shortened_url" in item for item in result["signals"])


def test_passive_web_auditor_flags_missing_headers_and_cookie_flags():
    findings = audit_response({
        "url": "https://example.test",
        "headers": {},
        "set_cookie": ["sid=fictional"],
    })
    identifiers = {item.finding_id for item in findings}
    assert {"WEB002", "WEB007", "WEB008"} <= identifiers
    with pytest.raises(ValueError):
        audit_response({"url": "file:///etc/passwd", "headers": {}})


def test_devsecops_secret_scanner_redacts_values(tmp_path):
    (tmp_path / "settings.py").write_text('api_key = "test-secret-material-123456"\n')
    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert "test-secret-material-123456" not in findings[0].evidence
    assert "REDACTED" in findings[0].evidence


def test_nmap_parser_is_offline_and_rejects_entities(tmp_path):
    source = tmp_path / "scan.xml"
    source.write_text(
        '<nmaprun><host><address addr="192.0.2.1"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/></port>'
        '<port protocol="tcp" portid="22"><state state="closed"/></port>'
        '</ports></host></nmaprun>'
    )
    result = parse_nmap_xml(source)
    assert result["hosts_scanned"] == 1
    assert result["hosts"][0]["open_ports"][0]["port"] == 443
    source.write_text('<!DOCTYPE x [<!ENTITY y "z">]><nmaprun/>')
    with pytest.raises(ValueError, match="DTD"):
        parse_nmap_xml(source)


def test_ops_triage_only_recommends_does_not_execute():
    result = triage_logs(["database connection pool exhausted"])
    assert result[0]["rule_id"] == "OPS003"
    assert result[0]["action_mode"] == "advisory_only_no_commands_executed"


def test_grc_evidence_is_not_compliance_attestation():
    result = assess_evidence({"controls": {"GRC001": {"evidence": "inventory.csv"}}})
    assert result["evidence_recorded"] == 1
    assert "not proof" in result["warning"]
    with pytest.raises(ValueError):
        assess_evidence({"controls": []})


def test_cli_exposes_all_ten_tools(tmp_path):
    records = tmp_path / "records.jsonl"
    records.write_text('{"transaction_id":"X1","amount":9000}\n')
    model = tmp_path / "model.json"
    model.write_text(json.dumps({"weights": {"amount": 0.01}, "features": {"amount": 10}}))
    events = tmp_path / "events.jsonl"
    events.write_text("\n".join(json.dumps({
        "timestamp": f"2026-12-09T10:0{i}:00Z",
        "event_type": "failed_login",
        "source_ip": "203.0.113.1",
    }) for i in range(5)))
    phishing = tmp_path / "phishing.json"
    phishing.write_text(json.dumps({"body": "Urgent action https://bit.ly/login"}))
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"url": "https://example.test", "headers": {}}))
    nmap = tmp_path / "nmap.xml"
    nmap.write_text("<nmaprun><host><address addr='192.0.2.1'/><ports/></host></nmaprun>")
    ops = tmp_path / "ops.jsonl"
    ops.write_text('{"message":"disk full"}\n')
    grc = tmp_path / "grc.json"
    grc.write_text('{"controls": {}}')
    cloud = tmp_path / "cloud"
    cloud.mkdir()
    (cloud / "infra.tf").write_text("encrypted = false")
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('safe')")

    commands = [
        ["fraud", "--input", str(records)],
        ["explain", "--input", str(model)],
        ["cloud", "--path", str(cloud)],
        ["siem", "--input", str(events)],
        ["phishing", "--input", str(phishing)],
        ["web-audit", "--input", str(web)],
        ["devsecops", "--path", str(source)],
        ["recon", "--input", str(nmap)],
        ["ops", "--input", str(ops)],
        ["grc", "--input", str(grc)],
    ]
    for index, command in enumerate(commands):
        output = tmp_path / f"out-{index}.json"
        assert cli_main([*command, "--output", str(output)]) == 0
        assert json.loads(output.read_text())["tool"]
