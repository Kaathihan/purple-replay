"""Data models for purple-replay scenarios, detection rules, and evaluation reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class TelemetryEvent:
    """A single normalized telemetry event (attack or benign noise)."""

    event_id: str
    timestamp: str
    event_type: str
    actor: str
    source_ip: str
    is_malicious: bool
    mitre_tactic: str = ""
    mitre_technique: str = ""
    ingestion_delay_seconds: float = 5.0
    description: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TelemetryEvent:
        return cls(
            event_id=str(data["event_id"]),
            timestamp=str(data["timestamp"]),
            event_type=str(data["event_type"]),
            actor=str(data.get("actor", "")),
            source_ip=str(data.get("source_ip", "")),
            is_malicious=bool(data["is_malicious"]),
            mitre_tactic=str(data.get("mitre_tactic", "")),
            mitre_technique=str(data.get("mitre_technique", "")),
            ingestion_delay_seconds=float(data.get("ingestion_delay_seconds", 5.0)),
            description=str(data.get("description", "")),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(slots=True)
class AttackScenario:
    """An Atomic-style purple-team scenario containing attack and benign noise events."""

    scenario_id: str
    name: str
    description: str
    mitre_tactic: str
    mitre_technique: str
    events: list[TelemetryEvent] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "description": self.description,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "events": [e.to_dict() for e in self.events],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttackScenario:
        return cls(
            scenario_id=str(data["scenario_id"]),
            name=str(data["name"]),
            description=str(data.get("description", "")),
            mitre_tactic=str(data.get("mitre_tactic", "")),
            mitre_technique=str(data.get("mitre_technique", "")),
            events=[TelemetryEvent.from_dict(e) for e in data.get("events", [])],
        )


@dataclass(slots=True)
class RuleCondition:
    """A single predicate evaluated against a TelemetryEvent."""

    field: str
    op: str
    value: Any = None
    case_sensitive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuleCondition:
        return cls(
            field=str(data["field"]),
            op=str(data["op"]),
            value=data.get("value"),
            case_sensitive=bool(data.get("case_sensitive", False)),
        )


@dataclass(slots=True)
class DetectionRule:
    """A declarative detection rule evaluated against telemetry events."""

    rule_id: str
    name: str
    description: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    event_types: list[str] = field(default_factory=list)
    match_mode: str = "all"  # "all" (AND) or "any" (OR)
    conditions: list[RuleCondition] = field(default_factory=list)
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "event_types": list(self.event_types),
            "match_mode": self.match_mode,
            "conditions": [c.to_dict() for c in self.conditions],
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DetectionRule:
        return cls(
            rule_id=str(data["rule_id"]),
            name=str(data["name"]),
            description=str(data.get("description", "")),
            severity=str(data.get("severity", "medium")),
            mitre_tactic=str(data.get("mitre_tactic", "")),
            mitre_technique=str(data.get("mitre_technique", "")),
            event_types=[str(x) for x in data.get("event_types", [])],
            match_mode=str(data.get("match_mode", "all")),
            conditions=[RuleCondition.from_dict(c) for c in data.get("conditions", [])],
            enabled=bool(data.get("enabled", True)),
        )


@dataclass(slots=True)
class ConfusionMetrics:
    """Classification metrics computed from TP, FP, FN, TN."""

    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    fpr: float = 0.0
    mttd_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScenarioResult:
    """Evaluation breakdown for a single attack scenario."""

    scenario_id: str
    name: str
    mitre_tactic: str
    mitre_technique: str
    total_events: int
    attack_events: int
    benign_events: int
    metrics: ConfusionMetrics
    missed_event_ids: list[str] = field(default_factory=list)
    false_positive_event_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "total_events": self.total_events,
            "attack_events": self.attack_events,
            "benign_events": self.benign_events,
            "metrics": self.metrics.to_dict(),
            "missed_event_ids": list(self.missed_event_ids),
            "false_positive_event_ids": list(self.false_positive_event_ids),
        }


@dataclass(slots=True)
class RuleResult:
    """Evaluation breakdown for a single detection rule."""

    rule_id: str
    name: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    enabled: bool
    tp: int = 0
    fp: int = 0
    precision: float = 0.0
    matched_event_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MitreCoverageEntry:
    """Coverage status for a single MITRE ATT&CK technique."""

    mitre_tactic: str
    mitre_technique: str
    total_attack_events: int
    detected_events: int
    missed_events: int
    recall: float
    status: str  # "covered", "partial", "blind_spot"
    covering_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class BlindSpot:
    """Represents a missed attack event or uncovered technique."""

    scenario_id: str
    event_id: str
    mitre_tactic: str
    mitre_technique: str
    event_type: str
    description: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ValidationReport:
    """Complete purple-team validation report."""

    generated_at: str
    total_scenarios: int
    total_rules: int
    enabled_rules: int
    total_events: int
    overall: ConfusionMetrics
    mitre_coverage_rate: float
    scenarios: list[ScenarioResult] = field(default_factory=list)
    rules: list[RuleResult] = field(default_factory=list)
    mitre_coverage: list[MitreCoverageEntry] = field(default_factory=list)
    blind_spots: list[BlindSpot] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "total_scenarios": self.total_scenarios,
            "total_rules": self.total_rules,
            "enabled_rules": self.enabled_rules,
            "total_events": self.total_events,
            "overall": self.overall.to_dict(),
            "mitre_coverage_rate": self.mitre_coverage_rate,
            "scenarios": [s.to_dict() for s in self.scenarios],
            "rules": [r.to_dict() for r in self.rules],
            "mitre_coverage": [m.to_dict() for m in self.mitre_coverage],
            "blind_spots": [b.to_dict() for b in self.blind_spots],
        }
