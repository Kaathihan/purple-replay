"""Detection rule evaluation engine and purple-team metrics calculator."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import re
from typing import Any

from purple_replay.models import (
    AttackScenario,
    BlindSpot,
    ConfusionMetrics,
    DetectionRule,
    MitreCoverageEntry,
    RuleCondition,
    RuleResult,
    ScenarioResult,
    TelemetryEvent,
    ValidationReport,
)


def _resolve_field(event: TelemetryEvent, field_path: str) -> tuple[bool, Any]:
    """Resolve a dotted field path against a TelemetryEvent."""
    parts = field_path.split(".")
    root_map: dict[str, Any] = {
        "event_id": event.event_id,
        "timestamp": event.timestamp,
        "event_type": event.event_type,
        "actor": event.actor,
        "source_ip": event.source_ip,
        "is_malicious": event.is_malicious,
        "mitre_tactic": event.mitre_tactic,
        "mitre_technique": event.mitre_technique,
        "description": event.description,
        "metadata": event.metadata,
    }
    if parts[0] not in root_map:
        return False, None

    current: Any = root_map[parts[0]]
    for part in parts[1:]:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def _normalize_str(val: Any, case_sensitive: bool) -> str:
    text = str(val)
    return text if case_sensitive else text.lower()


def evaluate_condition(event: TelemetryEvent, condition: RuleCondition) -> bool:
    """Evaluate a single RuleCondition against a TelemetryEvent."""
    found, actual = _resolve_field(event, condition.field)
    op = condition.op.lower()
    expected = condition.value

    if op == "exists":
        want_exists = True if expected is None else bool(expected)
        return (found and actual is not None) if want_exists else (not found or actual is None)

    if not found or actual is None:
        return op in {"not_equals", "not_contains", "not_in"}

    if op == "equals":
        if isinstance(actual, str) and isinstance(expected, str):
            return _normalize_str(actual, condition.case_sensitive) == _normalize_str(
                expected, condition.case_sensitive
            )
        return actual == expected

    if op == "not_equals":
        if isinstance(actual, str) and isinstance(expected, str):
            return _normalize_str(actual, condition.case_sensitive) != _normalize_str(
                expected, condition.case_sensitive
            )
        return actual != expected

    if op == "contains":
        if isinstance(actual, list):
            target = _normalize_str(expected, condition.case_sensitive)
            return any(target in _normalize_str(item, condition.case_sensitive) for item in actual)
        return _normalize_str(expected, condition.case_sensitive) in _normalize_str(
            actual, condition.case_sensitive
        )

    if op == "not_contains":
        if isinstance(actual, list):
            target = _normalize_str(expected, condition.case_sensitive)
            return all(
                target not in _normalize_str(item, condition.case_sensitive) for item in actual
            )
        return _normalize_str(expected, condition.case_sensitive) not in _normalize_str(
            actual, condition.case_sensitive
        )

    if op == "regex":
        flags = 0 if condition.case_sensitive else re.IGNORECASE
        try:
            pattern = re.compile(str(expected), flags)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern {expected!r} in condition: {exc}") from exc
        if isinstance(actual, list):
            return any(pattern.search(str(item)) is not None for item in actual)
        return pattern.search(str(actual)) is not None

    if op == "in":
        if not isinstance(expected, (list, tuple, set)):
            return False
        if isinstance(actual, str):
            norm_actual = _normalize_str(actual, condition.case_sensitive)
            return any(norm_actual == _normalize_str(item, condition.case_sensitive) for item in expected)
        return actual in expected

    if op == "not_in":
        if not isinstance(expected, (list, tuple, set)):
            return True
        if isinstance(actual, str):
            norm_actual = _normalize_str(actual, condition.case_sensitive)
            return all(norm_actual != _normalize_str(item, condition.case_sensitive) for item in expected)
        return actual not in expected

    if op in {"gt", "lt", "gte", "lte"}:
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if op == "gt":
            return a_num > e_num
        if op == "lt":
            return a_num < e_num
        if op == "gte":
            return a_num >= e_num
        return a_num <= e_num

    raise ValueError(f"Unsupported condition operator: {condition.op!r}")


def evaluate_rule(event: TelemetryEvent, rule: DetectionRule) -> bool:
    """Return True if an enabled DetectionRule matches the TelemetryEvent."""
    if not rule.enabled:
        return False
    if rule.event_types and event.event_type not in rule.event_types:
        return False
    if not rule.conditions:
        return False

    results = [evaluate_condition(event, cond) for cond in rule.conditions]
    if rule.match_mode.lower() == "any":
        return any(results)
    if rule.match_mode.lower() == "all":
        return all(results)
    raise ValueError(f"Unsupported match_mode {rule.match_mode!r} in rule {rule.rule_id}")


def compute_metrics(
    tp: int,
    fp: int,
    fn: int,
    tn: int,
    detection_delays: list[float] | None = None,
) -> ConfusionMetrics:
    """Compute Precision, Recall, F1, FPR, and MTTD from confusion counts."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    mttd = (
        round(sum(detection_delays) / len(detection_delays), 2)
        if detection_delays
        else None
    )
    return ConfusionMetrics(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        fpr=round(fpr, 4),
        mttd_seconds=mttd,
    )


def evaluate_suite(
    scenarios: list[AttackScenario],
    rules: list[DetectionRule],
) -> ValidationReport:
    """Evaluate all detection rules against all attack scenarios."""
    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_tn = 0
    total_delays: list[float] = []
    total_events = 0

    rule_tp: dict[str, int] = defaultdict(int)
    rule_fp: dict[str, int] = defaultdict(int)
    rule_matches: dict[str, list[str]] = defaultdict(list)

    # Track MITRE ATT&CK coverage per (tactic, technique)
    tech_totals: dict[tuple[str, str], int] = defaultdict(int)
    tech_detected: dict[tuple[str, str], int] = defaultdict(int)
    tech_rules: dict[tuple[str, str], set[str]] = defaultdict(set)

    scenario_results: list[ScenarioResult] = []
    blind_spots: list[BlindSpot] = []

    enabled_rules = [r for r in rules if r.enabled]
    enabled_techniques = {r.mitre_technique for r in enabled_rules if r.mitre_technique}

    for scenario in scenarios:
        s_tp = 0
        s_fp = 0
        s_fn = 0
        s_tn = 0
        s_delays: list[float] = []
        s_missed: list[str] = []
        s_fps: list[str] = []
        attack_count = 0
        benign_count = 0

        for event in scenario.events:
            total_events += 1
            tactic = event.mitre_tactic or scenario.mitre_tactic
            technique = event.mitre_technique or scenario.mitre_technique

            matched_rule_ids: list[str] = []
            for rule in rules:
                if evaluate_rule(event, rule):
                    matched_rule_ids.append(rule.rule_id)
                    rule_matches[rule.rule_id].append(event.event_id)
                    if event.is_malicious:
                        rule_tp[rule.rule_id] += 1
                    else:
                        rule_fp[rule.rule_id] += 1

            detected = len(matched_rule_ids) > 0
            if event.is_malicious:
                attack_count += 1
                tech_totals[(tactic, technique)] += 1
                if detected:
                    s_tp += 1
                    total_tp += 1
                    s_delays.append(event.ingestion_delay_seconds)
                    total_delays.append(event.ingestion_delay_seconds)
                    tech_detected[(tactic, technique)] += 1
                    tech_rules[(tactic, technique)].update(matched_rule_ids)
                else:
                    s_fn += 1
                    total_fn += 1
                    s_missed.append(event.event_id)
                    reason = (
                        f"Existing rule(s) for {technique} did not match event telemetry"
                        if technique in enabled_techniques
                        else f"No enabled detection rule targets {technique}"
                    )
                    blind_spots.append(
                        BlindSpot(
                            scenario_id=scenario.scenario_id,
                            event_id=event.event_id,
                            mitre_tactic=tactic,
                            mitre_technique=technique,
                            event_type=event.event_type,
                            description=event.description,
                            reason=reason,
                        )
                    )
            else:
                benign_count += 1
                if detected:
                    s_fp += 1
                    total_fp += 1
                    s_fps.append(event.event_id)
                else:
                    s_tn += 1
                    total_tn += 1

        scenario_results.append(
            ScenarioResult(
                scenario_id=scenario.scenario_id,
                name=scenario.name,
                mitre_tactic=scenario.mitre_tactic,
                mitre_technique=scenario.mitre_technique,
                total_events=len(scenario.events),
                attack_events=attack_count,
                benign_events=benign_count,
                metrics=compute_metrics(s_tp, s_fp, s_fn, s_tn, s_delays),
                missed_event_ids=s_missed,
                false_positive_event_ids=s_fps,
            )
        )

    rule_results: list[RuleResult] = []
    for rule in rules:
        tp = rule_tp[rule.rule_id]
        fp = rule_fp[rule.rule_id]
        prec = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
        rule_results.append(
            RuleResult(
                rule_id=rule.rule_id,
                name=rule.name,
                severity=rule.severity,
                mitre_tactic=rule.mitre_tactic,
                mitre_technique=rule.mitre_technique,
                enabled=rule.enabled,
                tp=tp,
                fp=fp,
                precision=prec,
                matched_event_ids=rule_matches[rule.rule_id],
            )
        )

    mitre_entries: list[MitreCoverageEntry] = []
    for (tactic, technique), total_atk in sorted(tech_totals.items()):
        det = tech_detected[(tactic, technique)]
        missed = total_atk - det
        rec = round(det / total_atk, 4) if total_atk > 0 else 0.0
        if det == total_atk and total_atk > 0:
            status = "covered"
        elif det > 0:
            status = "partial"
        else:
            status = "blind_spot"
        mitre_entries.append(
            MitreCoverageEntry(
                mitre_tactic=tactic,
                mitre_technique=technique,
                total_attack_events=total_atk,
                detected_events=det,
                missed_events=missed,
                recall=rec,
                status=status,
                covering_rules=sorted(tech_rules[(tactic, technique)]),
            )
        )

    mitre_coverage_rate = (
        round(
            sum(1 for entry in mitre_entries if entry.detected_events > 0)
            / len(mitre_entries),
            4,
        )
        if mitre_entries
        else 0.0
    )

    return ValidationReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        total_scenarios=len(scenarios),
        total_rules=len(rules),
        enabled_rules=len(enabled_rules),
        total_events=total_events,
        overall=compute_metrics(total_tp, total_fp, total_fn, total_tn, total_delays),
        mitre_coverage_rate=mitre_coverage_rate,
        scenarios=scenario_results,
        rules=rule_results,
        mitre_coverage=mitre_entries,
        blind_spots=blind_spots,
    )
