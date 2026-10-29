"""Tests for Markdown, JSON, and XSS-escaped HTML report rendering."""

from __future__ import annotations

import json

from purple_replay.evaluator import evaluate_suite
from purple_replay.models import (
    AttackScenario,
    DetectionRule,
    RuleCondition,
    TelemetryEvent,
)
from purple_replay.report import render_html, render_json, render_markdown
from purple_replay.scenarios import generate_default_rules, generate_default_scenarios


def test_render_markdown_and_json() -> None:
    report = evaluate_suite(generate_default_scenarios(), generate_default_rules())
    md = render_markdown(report)
    assert "# Purple-Replay Validation Report" in md
    assert "MITRE ATT&CK Coverage Matrix" in md
    assert "evt-oauth-atk-03" in md

    parsed = json.loads(render_json(report))
    assert parsed["overall"]["precision"] == 0.9
    assert parsed["overall"]["recall"] == 0.9
    assert len(parsed["scenarios"]) == 4


def test_render_html_self_contained_and_xss_escaped() -> None:
    xss_payload = '<script>alert("xss")</script>'
    attr_payload = '"><img src=x onerror=alert(1)>'
    scenarios = [
        AttackScenario(
            scenario_id=f"SCN-{xss_payload}",
            name=f"Scenario {xss_payload}",
            description=attr_payload,
            mitre_tactic="Execution",
            mitre_technique="T1059",
            events=[
                TelemetryEvent(
                    event_id=f"evt-{attr_payload}",
                    timestamp="2026-03-01T00:00:00Z",
                    event_type="process_start",
                    actor=xss_payload,
                    source_ip="127.0.0.1",
                    is_malicious=True,
                    description=xss_payload,
                )
            ],
        )
    ]
    rules = [
        DetectionRule(
            rule_id=f"RULE-{xss_payload}",
            name=f"Rule {attr_payload}",
            description=xss_payload,
            severity="high",
            mitre_tactic="Execution",
            mitre_technique="T1059",
            conditions=[RuleCondition(field="actor", op="equals", value="never-match")],
        )
    ]

    report = evaluate_suite(scenarios, rules)
    html_out = render_html(report)

    assert "<!DOCTYPE html>" in html_out
    assert "status-blind" in html_out
    assert "<script>alert" not in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in html_out
