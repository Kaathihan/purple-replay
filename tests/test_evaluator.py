"""Tests for detection rule evaluation, metrics math, and blind-spot detection."""

from __future__ import annotations

import pytest

from purple_replay.evaluator import (
    compute_metrics,
    evaluate_condition,
    evaluate_rule,
    evaluate_suite,
)
from purple_replay.models import (
    AttackScenario,
    DetectionRule,
    RuleCondition,
    TelemetryEvent,
)
from purple_replay.scenarios import generate_default_rules, generate_default_scenarios


def test_compute_metrics_exact_math_and_zero_division() -> None:
    m = compute_metrics(tp=9, fp=1, fn=1, tn=15, detection_delays=[4.0, 8.0])
    assert m.precision == 0.9
    assert m.recall == 0.9
    assert m.f1 == 0.9
    assert m.fpr == 0.0625
    assert m.mttd_seconds == 6.0

    empty = compute_metrics(tp=0, fp=0, fn=0, tn=0)
    assert empty.precision == 0.0
    assert empty.recall == 0.0
    assert empty.f1 == 0.0
    assert empty.fpr == 0.0
    assert empty.mttd_seconds is None


def test_evaluate_condition_operators() -> None:
    event = TelemetryEvent(
        event_id="e1",
        timestamp="2026-03-01T00:00:00Z",
        event_type="ci_process",
        actor="Builder",
        source_ip="10.0.0.5",
        is_malicious=True,
        metadata={
            "scopes": ["Mail.ReadWrite", "User.Read"],
            "count": 42,
            "flag": False,
        },
    )

    assert evaluate_condition(event, RuleCondition(field="actor", op="equals", value="builder"))
    assert not evaluate_condition(
        event, RuleCondition(field="actor", op="equals", value="builder", case_sensitive=True)
    )
    assert evaluate_condition(event, RuleCondition(field="actor", op="not_equals", value="other"))
    assert evaluate_condition(
        event, RuleCondition(field="metadata.scopes", op="contains", value="mail.readwrite")
    )
    assert evaluate_condition(
        event, RuleCondition(field="metadata.scopes", op="not_contains", value="Files.Read.All")
    )
    assert evaluate_condition(
        event, RuleCondition(field="metadata.scopes", op="regex", value=r"Mail\.(Read|Send)")
    )
    assert evaluate_condition(
        event, RuleCondition(field="event_type", op="in", value=["ci_process", "oauth_consent"])
    )
    assert evaluate_condition(
        event, RuleCondition(field="event_type", op="not_in", value=["mailbox_rule"])
    )
    assert evaluate_condition(event, RuleCondition(field="metadata.count", op="gt", value=40))
    assert evaluate_condition(event, RuleCondition(field="metadata.count", op="lt", value=50))
    assert evaluate_condition(event, RuleCondition(field="metadata.flag", op="exists", value=True))
    assert evaluate_condition(event, RuleCondition(field="metadata.missing", op="exists", value=False))

    with pytest.raises(ValueError, match="Invalid regex"):
        evaluate_condition(event, RuleCondition(field="actor", op="regex", value="[unclosed"))

    with pytest.raises(ValueError, match="Unsupported condition operator"):
        evaluate_condition(event, RuleCondition(field="actor", op="approx", value="x"))


def test_evaluate_rule_disabled_and_match_modes() -> None:
    event = TelemetryEvent(
        event_id="e1",
        timestamp="2026-03-01T00:00:00Z",
        event_type="oauth_consent",
        actor="user@corp.example",
        source_ip="1.2.3.4",
        is_malicious=True,
        metadata={"publisher_verified": False, "risk": "low"},
    )
    rule_any = DetectionRule(
        rule_id="R1",
        name="Any match",
        description="",
        severity="medium",
        mitre_tactic="Credential Access",
        mitre_technique="T1528",
        event_types=["oauth_consent"],
        match_mode="any",
        conditions=[
            RuleCondition(field="metadata.publisher_verified", op="equals", value=False),
            RuleCondition(field="metadata.risk", op="equals", value="high"),
        ],
    )
    assert evaluate_rule(event, rule_any)

    rule_any.enabled = False
    assert not evaluate_rule(event, rule_any)


def test_evaluate_suite_default_metrics_and_blind_spots() -> None:
    report = evaluate_suite(generate_default_scenarios(), generate_default_rules())
    assert report.total_scenarios == 4
    assert report.total_rules == 4
    assert report.enabled_rules == 4
    assert report.total_events == 26
    assert report.overall.tp == 9
    assert report.overall.fp == 1
    assert report.overall.fn == 1
    assert report.overall.tn == 15
    assert report.overall.precision == 0.9
    assert report.overall.recall == 0.9
    assert report.overall.f1 == 0.9
    assert report.overall.fpr == 0.0625
    assert report.overall.mttd_seconds is not None
    assert len(report.blind_spots) == 1
    assert report.blind_spots[0].event_id == "evt-oauth-atk-03"


def test_evaluate_suite_detects_full_technique_blind_spot() -> None:
    scenarios = [
        AttackScenario(
            scenario_id="SCN-TEST",
            name="Uncovered Technique",
            description="No rule exists for T1059.001",
            mitre_tactic="Execution",
            mitre_technique="T1059.001",
            events=[
                TelemetryEvent(
                    event_id="evt-ps-01",
                    timestamp="2026-03-01T00:00:00Z",
                    event_type="process_start",
                    actor="alice",
                    source_ip="10.0.0.2",
                    is_malicious=True,
                    description="Encoded PowerShell execution",
                )
            ],
        )
    ]
    report = evaluate_suite(scenarios, [])
    assert report.overall.recall == 0.0
    assert report.mitre_coverage_rate == 0.0
    assert report.mitre_coverage[0].status == "blind_spot"
    assert "No enabled detection rule targets T1059.001" in report.blind_spots[0].reason
