"""Every command that writes a file to ``--output`` creates the missing parent folders.

``evaluate --output-dir``, ``correlate-findings --output`` and ``emit-vex --output``
already created them, while ``export-evidence``, ``export-policy`` and
``emit-insights`` exited 2 with "No such file or directory" for the same path.
A user who points every command at ``./out/...`` should get one behaviour.

A path that cannot be created at all (a folder "inside" a regular file) still
exits 2 without a traceback; that case is covered here too.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oss_policy_kit.cli.main import app

runner = CliRunner()
REPO = Path(__file__).parents[2]

_REPORT = {
    "schema_version": "https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/reports/2.0",
    "contract_version": "reports/2.0",
    "target_path": "examples/hardened-repo",
    "profile": {"id": "github-level-1"},
    "summary_by_status": {"PASS": 1, "FAIL": 1},
    "controls": [
        {"id": "GOV-SEC-001", "state": "PASS", "message": "ok"},
        {"id": "CI-PIN-008", "state": "FAIL", "message": "mutable refs"},
    ],
}


def _args(command: str, tmp_path: Path, output: Path) -> list[str]:
    if command == "export-evidence":
        report = tmp_path / "evaluation-report.json"
        report.write_text(json.dumps(_REPORT), encoding="utf-8")
        return [
            "export-evidence",
            "--target",
            str(tmp_path),
            "--report",
            str(report),
            "--format",
            "sarif",
            "--output",
            str(output),
        ]
    if command == "export-policy":
        return ["export-policy", "--profile", "github-level-1", "--format", "rego", "--output", str(output)]
    return ["emit-insights", "--target", str(REPO / "examples" / "hardened-repo"), "--output", str(output)]


_COMMANDS = ["export-evidence", "export-policy", "emit-insights"]


@pytest.mark.parametrize("command", _COMMANDS)
def test_missing_parent_folders_are_created(tmp_path: Path, command: str) -> None:
    output = tmp_path / "out" / "nested" / "artifact.out"

    res = runner.invoke(app, _args(command, tmp_path, output))

    assert res.exit_code == 0, res.output
    assert output.is_file() and output.stat().st_size > 0


def test_emit_insights_merge_creates_parent_folders(tmp_path: Path) -> None:
    output = tmp_path / "out" / "fragment.yml"

    res = runner.invoke(
        app, ["emit-insights", "--target", str(REPO / "examples" / "hardened-repo"), "--merge", "--output", str(output)]
    )

    assert res.exit_code == 0, res.output
    assert output.is_file()


@pytest.mark.parametrize("command", _COMMANDS)
def test_a_parent_that_cannot_exist_still_exits_2(tmp_path: Path, command: str) -> None:
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    output = blocker / "artifact.out"

    res = runner.invoke(app, _args(command, tmp_path, output))

    assert res.exit_code == 2, res.output
    assert "Traceback" not in res.output
    assert not output.exists()
