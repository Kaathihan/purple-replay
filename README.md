# purple-replay

[![CI](https://github.com/Kaathihan/purple-replay/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/purple-replay/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/purple-replay/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/purple-replay/actions/workflows/codeql.yml)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img alt="purple-replay preview" src="assets/hero-light.svg" width="100%">
</picture>

**Purple Team Detection-as-Code & Telemetry Gap Validator** — runs declarative Atomic-style attack scenarios (paired with realistic benign noise) against detection rules to measure **Precision**, **Recall**, **F1**, **False-Positive Rate**, **Mean Time To Detect (MTTD)**, and **MITRE ATT&CK Coverage**.

Built with Python 3.11+ standard library only (**zero external runtime dependencies**).

## Why It Exists

Security teams frequently deploy SIEM/XDR detection rules without proving whether they actually catch multi-variant attacks—or whether they drown analysts in false positives from routine administrative activity. **purple-replay** treats detection engineering like software testing: it replays labeled malicious and benign telemetry against declarative rules, surfaces exact blind spots, generates a MITRE ATT&CK HTML heatmap, and enforces a configurable `--min-recall` CI/CD quality gate.

## Architecture

```mermaid
flowchart LR
    A["init-suite"] -->|generates| B["scenarios.json"]
    A -->|generates| C["rules.json"]
    B --> D["evaluator.py"]
    C --> D
    D -->|"TP / FP / FN / TN + MTTD"| E["ValidationReport"]
    E --> F["Console Summary + CI Gate"]
    E --> G["coverage.md"]
    E --> H["coverage.html Heatmap"]
    E --> I["coverage.json"]
```

## Built-in Atomic Scenarios

`purple-replay init-suite` generates four realistic cloud/identity/CI scenarios, each containing both malicious telemetry and benign operational noise:

1. **OAuth Consent Phishing (`T1528`)** — Unverified third-party OAuth apps requesting high-risk Graph/Workspace scopes vs. verified SaaS consents (Teams, Zoom, Slack).
2. **Inbox Exfiltration Rule (`T1114.003`)** — External forwarding/deletion mailbox rules targeting financial/credential keywords vs. benign newsletter and on-call routing rules.
3. **AiTM Token Replay (`T1539`)** — Session cookie/token replay across mismatched ASNs, headless user-agents, and unsatisfied MFA vs. corporate VPN/mobile roaming handoffs.
4. **CI Runner Secret Access (`T1552.001`)** — Untrusted PR/build steps reading `/proc/self/environ` or `~/.aws/credentials` vs. standard `pytest`, `pip`, and authorized OIDC steps.

## Installation

Requires Python 3.11 or newer.

### Linux / macOS

```bash
git clone https://github.com/Kaathihan/purple-replay.git && cd purple-replay
python3 -m venv .venv
.venv/bin/pip install -e .
```

### Windows (PowerShell)

```powershell
git clone https://github.com/Kaathihan/purple-replay.git; cd purple-replay
python -m venv .venv
.venv\Scripts\pip install -e .
```

## Quickstart & Usage

```bash
# 1. Generate sample attack scenarios and detection ruleset
.venv/bin/purple-replay init-suite --out-dir ./suite

# 2. Validate detection rules and enforce a CI recall gate
.venv/bin/purple-replay validate \
  --scenarios suite/scenarios.json \
  --rules suite/rules.json \
  --md coverage.md \
  --html coverage.html \
  --json coverage.json \
  --min-recall 0.8
```

If overall recall drops below `--min-recall`, `purple-replay validate` exits with code `1`, making it suitable as a detection-as-code CI/CD gate.

### Sample CLI Output

```text
$ .venv/bin/purple-replay init-suite --out-dir ./suite
Generated scenarios: ./suite/scenarios.json
Generated rules:     ./suite/rules.json

$ .venv/bin/purple-replay validate --scenarios suite/scenarios.json --rules suite/rules.json --md coverage.md --html coverage.html --json coverage.json --min-recall 0.8
=== Purple-Replay Validation Summary ===
Scenarios: 4 | Rules: 4/4 enabled | Events: 26
TP: 9  FP: 1  FN: 1  TN: 15 | Precision: 90.0%  Recall: 90.0%  F1: 90.0%  FPR: 6.2%  MTTD: 9.3s
MITRE ATT&CK Coverage: 100.0% (4 techniques)

Scenario                     Technique    TP  FP  FN    Prec     Rec
--------------------------------------------------------------------
OAuth Consent Phishing       T1528         2   0   1  100.0%   66.7%
Inbox Exfiltration Rule      T1114.003     2   0   0  100.0%  100.0%
AiTM Token Replay            T1539         3   1   0   75.0%  100.0%
CI Runner Secret Access      T1552.001     2   0   0  100.0%  100.0%

Blind Spots (1):
  - [T1528] evt-oauth-atk-03: Existing rule(s) for T1528 did not match event telemetry

Gate (--min-recall 80.0%): PASS (observed 90.0%)
```

## Animated Terminal Demo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.svg">
  <img alt="purple-replay animated terminal demo" src="assets/demo-light.svg" width="100%">
</picture>

## Runnable Examples

- **Bash (Linux / macOS)**: [`examples/demo.sh`](examples/demo.sh) — generates the sample suite in `/tmp/purple-replay-demo` and runs `validate` with `--min-recall 0.8`
- **PowerShell (Windows)**: [`examples/demo.ps1`](examples/demo.ps1) — generates the sample suite in `$env:TEMP\purple-replay-demo` and runs `validate` with `--min-recall 0.8`
- **Sample Markdown Report**: [`examples/sample-coverage.md`](examples/sample-coverage.md) — real validation & blind-spot report generated from the sample suite
- **Sample HTML Heatmap**: [`examples/sample-coverage.html`](examples/sample-coverage.html) — standalone MITRE ATT&CK coverage heatmap generated from the sample suite

## Declarative Rule Operators

Conditions in `rules.json` support dotted field paths (such as `metadata.scopes` or `metadata.command`) and the following operators:

- `equals`, `not_equals`
- `contains`, `not_contains`
- `regex`
- `in`, `not_in`
- `gt`, `lt`, `gte`, `lte`
- `exists`

## Field Use Cases

### 1. CI/CD Detection-as-Code Recall Gate
- **Scenario**: A detection engineering team wants pull requests modifying SIEM/XDR rules to automatically fail if overall recall against known attack telemetry drops below 80%.
- **Command**:
  ```bash
  .venv/bin/purple-replay validate --scenarios suite/scenarios.json --rules suite/rules.json --min-recall 0.8
  ```
- **Outcome**: Computes Precision, Recall, F1, FPR, and MTTD across malicious and benign events, returning exit code `0` when recall meets the threshold or `1` to block regressions in CI.

### 2. Identifying Blind Spots & Alert Fatigue Before Production Rollout
- **Scenario**: A SOC lead needs to prove whether a new rule for OAuth Consent Phishing (`T1528`) or AiTM Token Replay (`T1539`) catches all attack variants without triggering on legitimate Teams/VPN traffic.
- **Command**:
  ```bash
  .venv/bin/purple-replay validate --scenarios suite/scenarios.json --rules suite/rules.json --md coverage.md --json coverage.json
  ```
- **Outcome**: Pinpoints exact missed event IDs under `Blind Spots` (false negatives) and noisy benign matches (false positives) so analysts can tune logic before deploying to production.

### 3. Executive MITRE ATT&CK Coverage Heatmap Reporting
- **Scenario**: Ahead of a quarterly purple-team readout, leadership requests a visual summary of detection coverage and Mean Time To Detect across priority cloud and CI/CD techniques.
- **Command**:
  ```bash
  .venv/bin/purple-replay validate --scenarios suite/scenarios.json --rules suite/rules.json --html coverage.html
  ```
- **Outcome**: Generates a standalone `coverage.html` MITRE ATT&CK heatmap alongside per-technique TP/FP/FN breakdowns and MTTD metrics.

## Testing

Install development dependencies and run the test suite:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, OWASP/SLSA/CIS controls, known limits, and vulnerability reporting instructions.
