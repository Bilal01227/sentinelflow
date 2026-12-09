# FortressLab architecture and test strategy

## Architecture

```text
JSON / JSONL / local configuration / captured response / Nmap XML
                             |
                             v
                  bounded input validation
                             |
          +------------------+-------------------+
          |                  |                   |
      rule engines      parsers/adapters    evidence tracking
          |                  |                   |
          +------------------+-------------------+
                             |
                             v
                structured evidence + advice
                             |
                             v
              atomic JSON export / CI artifacts
```

The package keeps parsing separate from decision logic. There are no network clients, cloud SDKs, live sensors, model downloads or command-execution adapters. The operator chooses inputs and retains final decision authority.

## Project boundaries

- Fraud and explainability utilities accept explicit feature data and expose their scoring method.
- Cloud and DevSecOps scanners inspect local files only; they do not apply changes or upload source code.
- Mini-SIEM and IT operations utilities process local logs and emit suggested next steps without executing response actions.
- Phishing and web-header checks are offline analysis only.
- Network reconnaissance parses an existing Nmap XML report and does not start a scan.
- GRC records evidence references and requires human review of effectiveness.

## Test strategy

Unit tests cover schema validation, thresholds, timestamp handling, redaction, file-size and path boundaries, XML entity rejection, evidence-status semantics and deterministic output. A release candidate should additionally be tested against representative, permissioned customer data with false-positive review and a documented threat model. No production effectiveness claim should be inferred from unit tests or synthetic examples.
