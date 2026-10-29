"""Tests for scenario and ruleset generation and loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from purple_replay.scenarios import (
    generate_default_rules,
    generate_default_scenarios,
    load_rules,
    load_scenarios,
    write_default_suite,
)


def test_default_scenarios_cover_four_attack_classes_with_benign_noise() -> None:
    scenarios = generate_default_scenarios()
    assert len(scenarios) == 4
    names = {s.name for s in scenarios}
    assert names == {
        "OAuth Consent Phishing",
        "Inbox Exfiltration Rule",
        "AiTM Token Replay",
        "CI Runner Secret Access",
    }
    for scenario in scenarios:
        malicious = [e for e in scenario.events if e.is_malicious]
        benign = [e for e in scenario.events if not e.is_malicious]
        assert len(malicious) >= 2
        assert len(benign) >= 4
        assert scenario.mitre_technique.startswith("T")


def test_write_and_load_default_suite_roundtrip(tmp_path: Path) -> None:
    scenarios_path, rules_path = write_default_suite(tmp_path / "suite")
    assert scenarios_path.exists()
    assert rules_path.exists()

    loaded_scenarios = load_scenarios(scenarios_path)
    loaded_rules = load_rules(rules_path)
    assert len(loaded_scenarios) == len(generate_default_scenarios())
    assert len(loaded_rules) == len(generate_default_rules())
    assert loaded_scenarios[0].events[0].event_id == "evt-oauth-atk-01"
    assert loaded_rules[0].rule_id == "RULE-OAUTH-001"


def test_load_scenarios_rejects_invalid_root_type(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"not_scenarios": 123}), encoding="utf-8")
    with pytest.raises(ValueError, match="Scenarios JSON"):
        load_scenarios(bad_file)


def test_load_rules_rejects_invalid_root_type(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad_rules.json"
    bad_file.write_text(json.dumps({"not_rules": "oops"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Rules JSON"):
        load_rules(bad_file)
