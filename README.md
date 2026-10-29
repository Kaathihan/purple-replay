# purple-replay

**Purple Team Detection-as-Code & Telemetry Gap Validator** — runs declarative Atomic-style attack scenarios (paired with realistic benign noise) against detection rules to measure **Precision**, **Recall**, **F1**, **False-Positive Rate**, **Mean Time To Detect (MTTD)**, and **MITRE ATT&CK Coverage**.

Built with Python 3.11+ standard library only (**zero external runtime dependencies**).

## Architecture

```mermaid
flowchart LR
    A[init-suite] -->|generates| B[scenarios.json]
    A -->|generates| C[rules.json]
    B --> D[evaluator.py]
    C --> D
    D -->|TP / FP / FN / TN + MTTD| E[ValidationReport]
    E --> F[Console Summary + CI Gate]
    E --> G[coverage.md]
    E --> H[coverage.html Heatmap]
    E --> I[coverage.json]
```

## Built-in Atomic Scenarios

`purple-replay init-suite` generates four realistic cloud/identity/CI scenarios, each containing both malicious telemetry and benign operational noise:

1. **OAuth Consent Phishing (`T1528`)** — Unverified third-party OAuth apps requesting high-risk Graph/Workspace scopes vs. verified SaaS consents (Teams, Zoom, Slack).
2. **Inbox Exfiltration Rule (`T1114.003`)** — External forwarding/deletion mailbox rules targeting financial/credential keywords vs. benign newsletter and on-call routing rules.
3. **AiTM Token Replay (`T1539`)** — Session cookie/token replay across mismatched ASNs, headless user-agents, and unsatisfied MFA vs. corporate VPN/mobile roaming handoffs.
4. **CI Runner Secret Access (`T1552.001`)** — Untrusted PR/build steps reading `/proc/self/environ` or `~/.aws/credentials` vs. standard `pytest`, `pip`, and authorized OIDC steps.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Generate sample attack scenarios and detection ruleset
purple-replay init-suite --out-dir ./suite

# 2. Validate detection rules and enforce a CI recall gate
purple-replay validate \
  --scenarios suite/scenarios.json \
  --rules suite/rules.json \
  --md coverage.md \
  --html coverage.html \
  --json coverage.json \
  --min-recall 0.8
```

If overall recall drops below `--min-recall`, `purple-replay validate` exits with code `1`, making it suitable as a detection-as-code CI/CD gate.

## Declarative Rule Operators

Conditions in `rules.json` support dotted field paths (such as `metadata.scopes` or `metadata.command`) and the following operators:

- `equals`, `not_equals`
- `contains`, `not_contains`
- `regex`
- `in`, `not_in`
- `gt`, `lt`, `gte`, `lte`
- `exists`

## Security

See [SECURITY.md](SECURITY.md) for the threat model, OWASP/SLSA/CIS controls, known limits, and vulnerability reporting instructions.
