"""Tests for the purple-replay CLI."""

from __future__ import annotations

import json
from pathlib import Path

from purple_replay.cli import main


def test_cli_init_suite_and_validate_pass(tmp_path: Path, capsys) -> None:
    suite_dir = tmp_path / "suite"
    rc_init = main(["init-suite", "--out-dir", str(suite_dir)])
    assert rc_init == 0
    assert (suite_dir / "scenarios.json").exists()
    assert (suite_dir / "rules.json").exists()

    md_path = tmp_path / "out" / "coverage.md"
    html_path = tmp_path / "out" / "coverage.html"
    json_path = tmp_path / "out" / "coverage.json"

    rc_val = main(
        [
            "validate",
            "--scenarios",
            str(suite_dir / "scenarios.json"),
            "--rules",
            str(suite_dir / "rules.json"),
            "--md",
            str(md_path),
            "--html",
            str(html_path),
            "--json",
            str(json_path),
            "--min-recall",
            "0.8",
        ]
    )
    assert rc_val == 0
    assert md_path.exists()
    assert html_path.exists()
    assert json_path.exists()

    captured = capsys.readouterr()
    assert "Purple-Replay Validation Summary" in captured.out
    assert "Gate (--min-recall 80.0%): PASS" in captured.out

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["overall"]["recall"] == 0.9


def test_cli_validate_fails_when_below_min_recall(tmp_path: Path, capsys) -> None:
    suite_dir = tmp_path / "suite"
    assert main(["init-suite", "--out-dir", str(suite_dir)]) == 0

    rc_val = main(
        [
            "validate",
            "--scenarios",
            str(suite_dir / "scenarios.json"),
            "--rules",
            str(suite_dir / "rules.json"),
            "--min-recall",
            "0.95",
        ]
    )
    assert rc_val == 1
    captured = capsys.readouterr()
    assert "Gate (--min-recall 95.0%): FAIL" in captured.out


def test_cli_validate_invalid_args_and_missing_file(tmp_path: Path) -> None:
    assert main(["validate", "--scenarios", "missing.json", "--rules", "missing.json"]) == 2
    assert (
        main(
            [
                "validate",
                "--scenarios",
                str(tmp_path / "a.json"),
                "--rules",
                str(tmp_path / "b.json"),
                "--min-recall",
                "1.5",
            ]
        )
        == 2
    )
