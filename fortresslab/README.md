# FortressLab

**A local-first portfolio of ten explainable security and risk-analysis tools.**

FortressLab brings together ten independent, offline-first utilities. It follows three useful patterns from established open-source security projects: clear collection/analysis boundaries (Wazuh), small auditable checks with evidence (Prowler), and automation-friendly machine-readable outputs (OWASP ZAP). It is original implementation code and does not copy those projects.

## Included projects

| Project | Command | Purpose and boundary |
|---|---|---|
| Transaction Fraud Triage | \`fraud\` | Explainable rule scoring for supplied transaction records; not a trained bank fraud model. |
| Explainable AI | \`explain\` | Exact feature contributions for a supplied linear-logit model. |
| Cloud Posture Scanner | \`cloud\` | Static IaC/config checks; no cloud credentials or provider API calls. |
| Mini-SIEM | \`siem\` | JSONL event parsing and simple time-window correlations. |
| Phishing Analyzer | \`phishing\` | Offline URL/email indicators; never opens or resolves links. |
| Web Application Auditor | \`web-audit\` | Passive analysis of captured HTTP response headers and cookies; no target probing. |
| DevSecOps Scanner | \`devsecops\` | Local secret-pattern scan with redacted evidence. |
| Network Recon Mapper | \`recon\` | Offline Nmap XML parser; does not scan networks. |
| IT Operations Agent | \`ops\` | Read-only log triage and suggested runbooks; never runs shell commands. |
| GRC Evidence Tracker | \`grc\` | Evidence inventory for a small baseline; not a certification or compliance attestation. |

## Install

Python 3.10 or newer. From this directory:

\`\`\`bash
python -m pip install -e '.[dev]'
fortresslab --help
pytest --cov=fortresslab --cov-report=term-missing --cov-fail-under=80
\`\`\`

All tools run locally and use Python's standard library. Output is deterministic JSON written atomically to \`artifacts/\` by default. Input limits and validation are included to avoid unbounded file parsing.

## Examples

\`\`\`bash
fortresslab fraud --input samples/transactions.jsonl --output artifacts/fraud.json
fortresslab explain --input samples/linear-model.json --output artifacts/explanation.json
fortresslab cloud --path ./infrastructure --output artifacts/cloud-findings.json
fortresslab siem --input samples/security-events.jsonl --output artifacts/siem.json
fortresslab phishing --input samples/suspicious-message.json --output artifacts/phishing.json
fortresslab web-audit --input samples/web-response.json --output artifacts/web-audit.json
fortresslab devsecops --path ./source --output artifacts/secrets.json
fortresslab recon --input samples/nmap-scan.xml --output artifacts/recon.json
fortresslab ops --input samples/operations.jsonl --output artifacts/ops.json
fortresslab grc --input samples/grc-evidence.json --output artifacts/grc.json
\`\`\`

The sample files in \`samples/\` contain fictional examples only. Do not put personal data, production logs, credentials or private network details into public repositories.

## Security and limitations

- No module performs autonomous blocking, exploitation, credential testing, network scanning, or shell execution.
- Cloud and DevSecOps checks are heuristics; validate results and tune false positives before using them in a pipeline.
- Fraud scoring is a transparent rules engine, not a trained or calibrated production model. It must not make automatic account, credit, or payment decisions.
- Phishing analysis is offline and cannot establish sender identity, SPF/DKIM/DMARC alignment, domain reputation or URL destination safety.
- Web audit checks only the response snapshot provided; it does not crawl a website or test application logic.
- Nmap XML is accepted only as an existing report from an authorized assessment.
- GRC evidence presence does not prove control design or operating effectiveness and does not establish compliance or certification.
- JSONL parsing is bounded by input and line-size limits. Findings are decision support, not proof of compromise or compliance.

## Engineering references

- [Wazuh architecture](https://documentation.wazuh.com/current/getting-started/architecture.html) — separates telemetry collection, normalization/analysis, indexing and analyst views.
- [Prowler](https://github.com/prowler-cloud/prowler) — cloud checks, evidence and compliance-oriented output.
- [OWASP ZAP automation documentation](https://www.zaproxy.org/docs/automate/) — repeatable security testing workflows.
- [OWASP projects](https://owasp.github.io/projects/) — application-security project catalog.

These references inform architecture and workflows only; FortressLab does not embed or redistribute their source code.

## License

MIT. See the parent repository license.
