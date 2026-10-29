"""Markdown, self-contained HTML heatmap, JSON, and console report renderers."""

from __future__ import annotations

import html
import json

from purple_replay.models import ValidationReport


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _fmt_mttd(seconds: float | None) -> str:
    return f"{seconds:.1f}s" if seconds is not None else "N/A"


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_json(report: ValidationReport) -> str:
    """Render the ValidationReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_markdown(report: ValidationReport) -> str:
    """Render the ValidationReport as GitHub-flavored Markdown."""
    m = report.overall
    lines: list[str] = [
        "# Purple-Replay Validation Report",
        "",
        f"- **Generated:** `{report.generated_at}`",
        f"- **Scenarios:** {report.total_scenarios} | **Rules:** {report.enabled_rules}/{report.total_rules} enabled | **Total Events:** {report.total_events}",
        "",
        "## Overall Detection Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Precision | **{_pct(m.precision)}** ({m.tp} TP / {m.tp + m.fp} alerts) |",
        f"| Recall | **{_pct(m.recall)}** ({m.tp} TP / {m.tp + m.fn} attacks) |",
        f"| F1 Score | **{_pct(m.f1)}** |",
        f"| False-Positive Rate | **{_pct(m.fpr)}** ({m.fp} FP / {m.fp + m.tn} benign) |",
        f"| Mean Time To Detect (MTTD) | **{_fmt_mttd(m.mttd_seconds)}** |",
        f"| MITRE ATT&CK Coverage | **{_pct(report.mitre_coverage_rate)}** ({len(report.mitre_coverage)} techniques tested) |",
        "",
        "## Scenario Breakdown",
        "",
        "| Scenario | Technique | Events (Atk/Ben) | TP | FP | FN | Precision | Recall | F1 | MTTD |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for sc in report.scenarios:
        sm = sc.metrics
        lines.append(
            f"| {sc.name} (`{sc.scenario_id}`) | `{sc.mitre_technique}` | "
            f"{sc.total_events} ({sc.attack_events}/{sc.benign_events}) | "
            f"{sm.tp} | {sm.fp} | {sm.fn} | {_pct(sm.precision)} | "
            f"{_pct(sm.recall)} | {_pct(sm.f1)} | {_fmt_mttd(sm.mttd_seconds)} |"
        )

    lines.extend(
        [
            "",
            "## MITRE ATT&CK Coverage Matrix",
            "",
            "| Tactic | Technique | Detected / Total | Recall | Status | Covering Rules |",
            "|---|---|---:|---:|---|---|",
        ]
    )

    for entry in report.mitre_coverage:
        rules_str = ", ".join(f"`{r}`" for r in entry.covering_rules) if entry.covering_rules else "None"
        lines.append(
            f"| {entry.mitre_tactic} | `{entry.mitre_technique}` | "
            f"{entry.detected_events}/{entry.total_attack_events} | {_pct(entry.recall)} | "
            f"`{entry.status}` | {rules_str} |"
        )

    lines.extend(
        [
            "",
            "## Detection Rule Performance",
            "",
            "| Rule ID | Name | Severity | Technique | Enabled | TP | FP | Precision |",
            "|---|---|---|---|---|---:|---:|---:|",
        ]
    )

    for rule in report.rules:
        lines.append(
            f"| `{rule.rule_id}` | {rule.name} | `{rule.severity}` | "
            f"`{rule.mitre_technique}` | {'yes' if rule.enabled else 'no'} | "
            f"{rule.tp} | {rule.fp} | {_pct(rule.precision)} |"
        )

    lines.extend(["", "## Blind Spots & Missed Telemetry", ""])
    if not report.blind_spots:
        lines.append("No blind spots detected — all attack events were caught.")
    else:
        lines.extend(
            [
                "| Scenario | Event ID | Technique | Event Type | Reason |",
                "|---|---|---|---|---|",
            ]
        )
        for bs in report.blind_spots:
            lines.append(
                f"| `{bs.scenario_id}` | `{bs.event_id}` | `{bs.mitre_technique}` | "
                f"`{bs.event_type}` | {bs.reason} |"
            )

    lines.append("")
    return "\n".join(lines)


def render_html(report: ValidationReport) -> str:
    """Render a self-contained HTML5 coverage & heatmap report with strict XSS escaping."""
    m = report.overall

    heatmap_cells: list[str] = []
    for entry in report.mitre_coverage:
        status_cls = (
            "status-covered"
            if entry.status == "covered"
            else ("status-partial" if entry.status == "partial" else "status-blind")
        )
        rules_text = ", ".join(entry.covering_rules) if entry.covering_rules else "No covering rules"
        heatmap_cells.append(
            f'<div class="heatmap-cell {status_cls}">'
            f'<div class="hm-tech">{_esc(entry.mitre_technique)}</div>'
            f'<div class="hm-tactic">{_esc(entry.mitre_tactic)}</div>'
            f'<div class="hm-score">{_esc(_pct(entry.recall))} '
            f'({entry.detected_events}/{entry.total_attack_events})</div>'
            f'<div class="hm-rules">{_esc(rules_text)}</div>'
            f"</div>"
        )

    scenario_rows: list[str] = []
    for sc in report.scenarios:
        sm = sc.metrics
        scenario_rows.append(
            "<tr>"
            f"<td><strong>{_esc(sc.name)}</strong><br><span class=\"muted\">{_esc(sc.scenario_id)}</span></td>"
            f"<td><code>{_esc(sc.mitre_technique)}</code><br><span class=\"muted\">{_esc(sc.mitre_tactic)}</span></td>"
            f"<td>{sc.attack_events} / {sc.benign_events}</td>"
            f"<td>{sm.tp}</td>"
            f"<td>{sm.fp}</td>"
            f"<td>{sm.fn}</td>"
            f"<td>{_esc(_pct(sm.precision))}</td>"
            f"<td>{_esc(_pct(sm.recall))}</td>"
            f"<td>{_esc(_pct(sm.f1))}</td>"
            f"<td>{_esc(_fmt_mttd(sm.mttd_seconds))}</td>"
            "</tr>"
        )

    rule_rows: list[str] = []
    for rule in report.rules:
        rule_rows.append(
            "<tr>"
            f"<td><code>{_esc(rule.rule_id)}</code></td>"
            f"<td>{_esc(rule.name)}</td>"
            f"<td><span class=\"badge\">{_esc(rule.severity)}</span></td>"
            f"<td><code>{_esc(rule.mitre_technique)}</code></td>"
            f"<td>{'Enabled' if rule.enabled else 'Disabled'}</td>"
            f"<td>{rule.tp}</td>"
            f"<td>{rule.fp}</td>"
            f"<td>{_esc(_pct(rule.precision))}</td>"
            "</tr>"
        )

    if not report.blind_spots:
        blind_spot_html = '<p class="ok-banner">No blind spots detected — 100% of attack events were caught.</p>'
    else:
        bs_rows = [
            "<tr>"
            f"<td><code>{_esc(bs.scenario_id)}</code></td>"
            f"<td><code>{_esc(bs.event_id)}</code></td>"
            f"<td><code>{_esc(bs.mitre_technique)}</code></td>"
            f"<td><code>{_esc(bs.event_type)}</code></td>"
            f"<td>{_esc(bs.description)}</td>"
            f"<td>{_esc(bs.reason)}</td>"
            "</tr>"
            for bs in report.blind_spots
        ]
        blind_spot_html = (
            "<table><thead><tr>"
            "<th>Scenario</th><th>Event ID</th><th>Technique</th>"
            "<th>Event Type</th><th>Description</th><th>Reason</th>"
            "</tr></thead><tbody>"
            + "".join(bs_rows)
            + "</tbody></table>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Purple-Replay Coverage Report</title>
<style>
  :root {{
    --bg: #0f172a;
    --panel: #1e293b;
    --border: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --green: #16a34a;
    --amber: #d97706;
    --red: #dc2626;
    --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 2rem;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1, h2 {{ margin-top: 2rem; margin-bottom: 0.75rem; }}
  h1 {{ margin-top: 0; font-size: 1.75rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 1.5rem; }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 1rem;
    margin-bottom: 2rem;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1rem;
  }}
  .card-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .card-value {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; color: var(--accent); }}
  .heatmap {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 1rem;
  }}
  .heatmap-cell {{
    border-radius: 10px;
    padding: 1rem;
    border: 1px solid var(--border);
  }}
  .status-covered {{ background: rgba(22, 163, 74, 0.2); border-color: var(--green); }}
  .status-partial {{ background: rgba(217, 119, 6, 0.2); border-color: var(--amber); }}
  .status-blind {{ background: rgba(220, 38, 38, 0.2); border-color: var(--red); }}
  .hm-tech {{ font-weight: 700; font-size: 1.05rem; }}
  .hm-tactic {{ color: var(--muted); font-size: 0.85rem; }}
  .hm-score {{ font-size: 1.2rem; font-weight: 700; margin: 0.4rem 0; }}
  .hm-rules {{ font-size: 0.8rem; color: var(--muted); word-break: break-word; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }}
  th, td {{
    padding: 0.7rem 0.85rem;
    border-bottom: 1px solid var(--border);
    text-align: left;
    font-size: 0.9rem;
    vertical-align: top;
  }}
  th {{ background: rgba(15, 23, 42, 0.6); color: var(--muted); font-weight: 600; }}
  code {{
    background: rgba(15, 23, 42, 0.7);
    padding: 0.12rem 0.35rem;
    border-radius: 4px;
    font-size: 0.85em;
  }}
  .muted {{ color: var(--muted); font-size: 0.82rem; }}
  .badge {{
    display: inline-block;
    padding: 0.15rem 0.5rem;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.15);
    color: var(--accent);
    font-size: 0.78rem;
    text-transform: uppercase;
  }}
  .ok-banner {{
    background: rgba(22, 163, 74, 0.18);
    border: 1px solid var(--green);
    border-radius: 8px;
    padding: 0.9rem 1rem;
  }}
</style>
</head>
<body>
<div class="container">
  <h1>Purple-Replay Detection Coverage Report</h1>
  <div class="meta">
    Generated: <code>{_esc(report.generated_at)}</code> |
    Scenarios: {report.total_scenarios} |
    Rules: {report.enabled_rules}/{report.total_rules} enabled |
    Events: {report.total_events}
  </div>

  <div class="cards">
    <div class="card"><div class="card-label">Precision</div><div class="card-value">{_esc(_pct(m.precision))}</div></div>
    <div class="card"><div class="card-label">Recall</div><div class="card-value">{_esc(_pct(m.recall))}</div></div>
    <div class="card"><div class="card-label">F1 Score</div><div class="card-value">{_esc(_pct(m.f1))}</div></div>
    <div class="card"><div class="card-label">False-Positive Rate</div><div class="card-value">{_esc(_pct(m.fpr))}</div></div>
    <div class="card"><div class="card-label">MTTD</div><div class="card-value">{_esc(_fmt_mttd(m.mttd_seconds))}</div></div>
    <div class="card"><div class="card-label">ATT&amp;CK Coverage</div><div class="card-value">{_esc(_pct(report.mitre_coverage_rate))}</div></div>
  </div>

  <h2>MITRE ATT&amp;CK Heatmap</h2>
  <div class="heatmap">
    {"".join(heatmap_cells)}
  </div>

  <h2>Scenario Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th>Scenario</th><th>Technique</th><th>Atk / Ben</th>
        <th>TP</th><th>FP</th><th>FN</th>
        <th>Precision</th><th>Recall</th><th>F1</th><th>MTTD</th>
      </tr>
    </thead>
    <tbody>
      {"".join(scenario_rows)}
    </tbody>
  </table>

  <h2>Detection Rule Performance</h2>
  <table>
    <thead>
      <tr>
        <th>Rule ID</th><th>Name</th><th>Severity</th><th>Technique</th>
        <th>Status</th><th>TP</th><th>FP</th><th>Precision</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rule_rows)}
    </tbody>
  </table>

  <h2>Blind Spots &amp; Missed Telemetry</h2>
  {blind_spot_html}
</div>
</body>
</html>
"""


def format_console_summary(
    report: ValidationReport,
    min_recall: float | None = None,
) -> str:
    """Format a concise terminal summary table for CLI output."""
    m = report.overall
    lines: list[str] = [
        "=== Purple-Replay Validation Summary ===",
        f"Scenarios: {report.total_scenarios} | Rules: {report.enabled_rules}/{report.total_rules} enabled | Events: {report.total_events}",
        (
            f"TP: {m.tp}  FP: {m.fp}  FN: {m.fn}  TN: {m.tn} | "
            f"Precision: {_pct(m.precision)}  Recall: {_pct(m.recall)}  "
            f"F1: {_pct(m.f1)}  FPR: {_pct(m.fpr)}  MTTD: {_fmt_mttd(m.mttd_seconds)}"
        ),
        f"MITRE ATT&CK Coverage: {_pct(report.mitre_coverage_rate)} ({len(report.mitre_coverage)} techniques)",
        "",
        f"{'Scenario':<28} {'Technique':<11} {'TP':>3} {'FP':>3} {'FN':>3} {'Prec':>7} {'Rec':>7}",
        "-" * 68,
    ]

    for sc in report.scenarios:
        sm = sc.metrics
        lines.append(
            f"{sc.name[:27]:<28} {sc.mitre_technique:<11} "
            f"{sm.tp:>3} {sm.fp:>3} {sm.fn:>3} {_pct(sm.precision):>7} {_pct(sm.recall):>7}"
        )

    if report.blind_spots:
        lines.extend(["", f"Blind Spots ({len(report.blind_spots)}):"])
        for bs in report.blind_spots:
            lines.append(f"  - [{bs.mitre_technique}] {bs.event_id}: {bs.reason}")

    if min_recall is not None:
        gate_status = "PASS" if m.recall >= min_recall else "FAIL"
        lines.extend(
            [
                "",
                f"Gate (--min-recall {_pct(min_recall)}): {gate_status} (observed {_pct(m.recall)})",
            ]
        )

    return "\n".join(lines)
