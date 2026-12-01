# Purple-Replay Validation Report

- **Generated:** `2026-12-01T19:37:04Z`
- **Scenarios:** 4 | **Rules:** 4/4 enabled | **Total Events:** 26

## Overall Detection Metrics

| Metric | Value |
|---|---|
| Precision | **90.0%** (9 TP / 10 alerts) |
| Recall | **90.0%** (9 TP / 10 attacks) |
| F1 Score | **90.0%** |
| False-Positive Rate | **6.2%** (1 FP / 16 benign) |
| Mean Time To Detect (MTTD) | **9.3s** |
| MITRE ATT&CK Coverage | **100.0%** (4 techniques tested) |

## Scenario Breakdown

| Scenario | Technique | Events (Atk/Ben) | TP | FP | FN | Precision | Recall | F1 | MTTD |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| OAuth Consent Phishing (`SCN-OAUTH-001`) | `T1528` | 7 (3/4) | 2 | 0 | 1 | 100.0% | 66.7% | 80.0% | 10.0s |
| Inbox Exfiltration Rule (`SCN-INBOX-002`) | `T1114.003` | 6 (2/4) | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% | 16.5s |
| AiTM Token Replay (`SCN-AITM-003`) | `T1539` | 7 (3/4) | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% | 7.3s |
| CI Runner Secret Access (`SCN-CI-004`) | `T1552.001` | 6 (2/4) | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% | 4.5s |

## MITRE ATT&CK Coverage Matrix

| Tactic | Technique | Detected / Total | Recall | Status | Covering Rules |
|---|---|---:|---:|---|---|
| Collection | `T1114.003` | 2/2 | 100.0% | `covered` | `RULE-INBOX-001` |
| Credential Access | `T1528` | 2/3 | 66.7% | `partial` | `RULE-OAUTH-001` |
| Credential Access | `T1539` | 3/3 | 100.0% | `covered` | `RULE-AITM-001` |
| Credential Access | `T1552.001` | 2/2 | 100.0% | `covered` | `RULE-CI-001` |

## Detection Rule Performance

| Rule ID | Name | Severity | Technique | Enabled | TP | FP | Precision |
|---|---|---|---|---|---:|---:|---:|
| `RULE-OAUTH-001` | Unverified High-Privilege OAuth App Consent | `high` | `T1528` | yes | 2 | 0 | 100.0% |
| `RULE-INBOX-001` | Suspicious External Inbox Forwarding Rule | `high` | `T1114.003` | yes | 2 | 0 | 100.0% |
| `RULE-AITM-001` | AiTM Session Token Replay Anomaly | `critical` | `T1539` | yes | 3 | 1 | 75.0% |
| `RULE-CI-001` | CI Runner Sensitive Credential Access | `critical` | `T1552.001` | yes | 2 | 0 | 100.0% |

## Blind Spots & Missed Telemetry

| Scenario | Event ID | Technique | Event Type | Reason |
|---|---|---|---|---|
| `SCN-OAUTH-001` | `evt-oauth-atk-03` | `T1528` | `oauth_consent` | Existing rule(s) for T1528 did not match event telemetry |
