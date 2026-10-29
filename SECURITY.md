# Security Policy — purple-replay

## What needs protecting

`purple-replay` ingests declarative attack scenarios, telemetry logs, and detection rules to compute coverage metrics and render Markdown, JSON, and HTML reports.

- **Assets at risk:** Integrity of detection-as-code CI gates, analyst browsers viewing generated HTML coverage reports, and host stability when evaluating untrusted regex patterns in detection rules.
- **Threat actors & vectors:** Malicious or compromised telemetry/rule inputs attempting Cross-Site Scripting (XSS) via crafted event descriptions, actor names, or rule metadata rendered into HTML reports; malformed or catastrophic-backtracking regex patterns; and supply-chain tampering in CI/CD dependencies or workflows.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| Strict HTML output escaping (`report.py`) | Escapes all dynamic fields (`html.escape(..., quote=True)`) before embedding into self-contained HTML5 reports; zero external CDN scripts or stylesheets. | OWASP A03 (Injection / XSS), CIS |
| Zero external runtime dependencies (`pyproject.toml`) | Uses Python 3.11+ standard library only (`json`, `re`, `html`, `argparse`, `dataclasses`). | OWASP A06, SLSA |
| Safe input & regex validation (`evaluator.py`, `cli.py`) | Validates JSON schema roots, bounds `--min-recall` to `[0.0, 1.0]`, and catches invalid regex compilation errors cleanly. | OWASP A03, A04 |
| CI/CD & supply-chain hardening (`.github/workflows/`) | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown with semver-major ignored. | SLSA, OWASP A05 / A06 |

## Telemetry & secrets handling

`purple-replay` operates offline on local JSON files and does not require cloud credentials or network access. Avoid placing real production secrets or unredacted PII inside committed `scenarios.json` fixtures; use synthetic identifiers as demonstrated in `init-suite`.

## Known limits

- `purple-replay` evaluates single-event declarative rules in memory; it does not perform cross-event stateful correlation or time-windowed joins.
- Python's stdlib `re` engine does not enforce an execution timeout on pathological backtracking regexes supplied in untrusted `rules.json` files. Only evaluate trusted or peer-reviewed rulesets.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/purple-replay/security/advisories/new
