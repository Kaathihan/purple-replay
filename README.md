# purple-replay

[![CI](https://github.com/Kaathihan/purple-replay/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/purple-replay/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/purple-replay/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/purple-replay/actions/workflows/codeql.yml)

`purple-replay` is a zero-dependency Python 3.11+ CLI for testing detection rules against labeled attack and benign telemetry. It replays atomic-style scenarios against declarative rules to measure Precision, Recall, F1, False-Positive Rate, and MTTD, outputs a MITRE ATT&CK HTML heatmap, and exits non-zero if recall drops below `--min-recall` in CI.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.svg">
  <img alt="purple-replay animated terminal demo" src="assets/demo-light.svg" width="100%">
</picture>

## What it covers

- OAuth consent phishing vs. verified SaaS consents (`T1528`)
- Inbox exfiltration forwarding/deletion rules vs. routine routing rules (`T1114.003`)
- AiTM token replay across mismatched ASNs and user-agents vs. corporate VPN handoffs (`T1539`)
- CI runner secret access in `/proc/self/environ` or `~/.aws/credentials` vs. standard build steps (`T1552.001`)
- Dotted-path rule operators: `equals`, `not_equals`, `contains`, `not_contains`, `regex`, `in`, `not_in`, `gt`, `lt`, `gte`, `lte`, `exists`

## Setup

Requires Python 3.11 or newer. No external runtime dependencies.

macOS / Linux:

```bash
git clone https://github.com/Kaathihan/purple-replay.git && cd purple-replay
python3 -m venv .venv && .venv/bin/pip install -e .
```

Windows (PowerShell):

```powershell
git clone https://github.com/Kaathihan/purple-replay.git; cd purple-replay
python -m venv .venv; .venv\Scripts\pip install -e .
```

## Usage

```bash
# Generate sample scenarios and detection rules
.venv/bin/purple-replay init-suite --out-dir ./suite

# Validate rules and enforce an 80% recall gate in CI
.venv/bin/purple-replay validate \
  --scenarios suite/scenarios.json \
  --rules suite/rules.json \
  --md coverage.md \
  --html coverage.html \
  --json coverage.json \
  --min-recall 0.8
```

Runnable examples: [examples/demo.sh](examples/demo.sh), [examples/demo.ps1](examples/demo.ps1), [examples/sample-coverage.md](examples/sample-coverage.md), and [examples/sample-coverage.html](examples/sample-coverage.html).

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

## Tests

14 tests pass:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, known limits, and vulnerability reporting.
