"""SARIF-ingest SAST adapters (Fase 4): zizmor, poutine, OSV-Scanner, gitleaks.

Validates the shared `_parse_sarif_findings` helper plus the four concrete
adapters introduced in v5.9.0. Each adapter reads a raw SARIF 2.1.0 file
dropped at `.oss-policy-kit/evidence/sast/<tool>.sarif.json`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from oss_policy_kit.application.evaluators import (
    EvalContext,
    _parse_sarif_findings,
    _parse_zizmor_severity_properties,
    eval_sast_gitleaks_069,
    eval_sast_osv_068,
    eval_sast_poutine_067,
    eval_sast_zizmor_066,
)
from oss_policy_kit.domain.models import ControlStatus
from oss_policy_kit.infrastructure.aws_ci_parser import AwsCiAnalysis
from oss_policy_kit.infrastructure.azure_pipeline_parser import AzurePipelineAnalysis
from oss_policy_kit.infrastructure.workflow_parser import WorkflowAnalysis


def _ctx(tmp_path: Path, profile_id: str = "appsec-sast-sca-1") -> EvalContext:
    return EvalContext(
        repo_root=tmp_path,
        profile_id=profile_id,
        workflows=WorkflowAnalysis(),
        azure_pipelines=AzurePipelineAnalysis(),
        aws_ci=AwsCiAnalysis(),
        scorecard=None,
    )


def _write_sarif(tmp_path: Path, tool_filename: str, payload: dict) -> Path:
    sast_dir = tmp_path / ".oss-policy-kit" / "evidence" / "sast"
    sast_dir.mkdir(parents=True, exist_ok=True)
    p = sast_dir / tool_filename
    p.write_text(json.dumps(payload), encoding="utf-8")
    return p


def _sarif(*, errors: int = 0, warnings: int = 0, notes: int = 0) -> dict:
    """Build a minimal SARIF 2.1.0 doc with explicit-level results."""

    results = []
    for _ in range(errors):
        results.append({"level": "error", "message": {"text": "x"}})
    for _ in range(warnings):
        results.append({"level": "warning", "message": {"text": "x"}})
    for _ in range(notes):
        results.append({"level": "note", "message": {"text": "x"}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "test", "rules": []}}, "results": results}],
    }


# --- Helper unit tests ------------------------------------------------------


def test_parse_sarif_counts_explicit_levels(tmp_path: Path) -> None:
    p = tmp_path / "x.sarif.json"
    p.write_text(json.dumps(_sarif(errors=2, warnings=3, notes=1)), encoding="utf-8")
    counts, err = _parse_sarif_findings(p)
    assert err is None
    assert counts == {"error": 2, "warning": 3, "note": 1, "none": 0}


def test_parse_sarif_uses_rule_default_level_when_result_omits(tmp_path: Path) -> None:
    p = tmp_path / "x.sarif.json"
    payload = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {"id": "R1", "defaultConfiguration": {"level": "error"}},
                            {"id": "R2", "defaultConfiguration": {"level": "note"}},
                        ]
                    }
                },
                "results": [{"ruleId": "R1"}, {"ruleId": "R2"}, {"ruleId": "R-missing"}],
            }
        ]
    }
    p.write_text(json.dumps(payload), encoding="utf-8")
    counts, err = _parse_sarif_findings(p)
    assert err is None
    # R-missing falls back to "warning" per SARIF spec.
    assert counts == {"error": 1, "warning": 1, "note": 1, "none": 0}


def test_parse_sarif_rejects_malformed_json(tmp_path: Path) -> None:
    p = tmp_path / "x.sarif.json"
    p.write_text("{ not json", encoding="utf-8")
    counts, err = _parse_sarif_findings(p)
    assert counts is None
    assert err is not None
    assert "parse" in err.lower() or "json" in err.lower()


def test_parse_sarif_rejects_utf16_without_crash(tmp_path: Path) -> None:
    p = tmp_path / "x.sarif.json"
    p.write_text(json.dumps(_sarif()), encoding="utf-16")
    counts, err = _parse_sarif_findings(p)
    assert counts is None
    assert err is not None
    assert "utf-8" in err.lower() or "decode" in err.lower()


def test_parse_sarif_rejects_deep_json_without_crash(tmp_path: Path) -> None:
    p = tmp_path / "x.sarif.json"
    depth = 5000
    p.write_text(
        '{"version":"2.1.0","runs":[],"nested":' + ('{"a":' * depth) + '"x"' + ("}" * depth) + "}",
        encoding="utf-8",
    )
    counts, err = _parse_sarif_findings(p)
    assert counts is None
    assert err is not None
    assert "deeply nested" in err.lower()


def test_parse_sarif_rejects_missing_runs(tmp_path: Path) -> None:
    p = tmp_path / "x.sarif.json"
    p.write_text(json.dumps({"foo": "bar"}), encoding="utf-8")
    counts, err = _parse_sarif_findings(p)
    assert counts is None
    assert err is not None


# --- Adapter tests: shared shape parametrized over the four adapters --------


_ADAPTERS = [
    (eval_sast_zizmor_066, "zizmor.sarif.json", "zizmor"),
    (eval_sast_poutine_067, "poutine.sarif.json", "poutine"),
    (eval_sast_osv_068, "osv-scanner.sarif.json", "osv-scanner"),
    (eval_sast_gitleaks_069, "gitleaks.sarif.json", "gitleaks"),
]


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_manual_review_when_no_evidence(fn, filename, name, tmp_path: Path) -> None:
    out = fn(_ctx(tmp_path))
    assert out.status == ControlStatus.MANUAL_REVIEW_REQUIRED
    assert filename in out.reason


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_pass_when_sarif_has_no_findings(fn, filename, name, tmp_path: Path) -> None:
    _write_sarif(tmp_path, filename, _sarif())
    out = fn(_ctx(tmp_path))
    assert out.status == ControlStatus.PASS
    assert "error=0" in out.reason


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_fail_on_error_finding(fn, filename, name, tmp_path: Path) -> None:
    _write_sarif(tmp_path, filename, _sarif(errors=1))
    out = fn(_ctx(tmp_path))
    assert out.status == ControlStatus.FAIL


@pytest.mark.parametrize(
    "fn, filename, name",
    [a for a in _ADAPTERS if a[0] in (eval_sast_zizmor_066, eval_sast_poutine_067)],
    ids=lambda x: getattr(x, "__name__", str(x)),
)
def test_zizmor_and_poutine_pass_on_warnings_only(fn, filename, name, tmp_path: Path) -> None:
    """zizmor / poutine pass on warning-only output (fail_on_warning=False)."""
    _write_sarif(tmp_path, filename, _sarif(warnings=3))
    out = fn(_ctx(tmp_path))
    assert out.status == ControlStatus.PASS


def test_gitleaks_fails_on_warning_only(tmp_path: Path) -> None:
    """Gitleaks treats any finding (even warning) as block — secrets are zero-tolerance."""
    _write_sarif(tmp_path, "gitleaks.sarif.json", _sarif(warnings=1))
    out = eval_sast_gitleaks_069(_ctx(tmp_path))
    assert out.status == ControlStatus.FAIL


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_manual_review_on_malformed_sarif(fn, filename, name, tmp_path: Path) -> None:
    sast_dir = tmp_path / ".oss-policy-kit" / "evidence" / "sast"
    sast_dir.mkdir(parents=True, exist_ok=True)
    (sast_dir / filename).write_text("{not valid", encoding="utf-8")
    out = fn(_ctx(tmp_path))
    assert out.status == ControlStatus.MANUAL_REVIEW_REQUIRED


# --- Files that do not hold the results of a scan ---------------------------

_NOT_THE_RESULTS_OF_A_SCAN = {
    "only a declared schema": {"$schema": "https://example.test/sarif-schema-2.1.0.json"},
    "null runs": {"runs": None},
    "no runs": {"runs": []},
    "a run that is not an object": {"runs": ["x"]},
    "a run without results": {"runs": [{"tool": {"driver": {"name": "scanner"}}}]},
    "results that are not a list": {"runs": [{"results": {"a": {"level": "error"}}}]},
    "a result that is not an object": {"runs": [{"results": ["x"]}]},
    "a clean run beside one without results": {"runs": [{"results": []}, {"tool": {}}]},
}


@pytest.mark.parametrize("payload", list(_NOT_THE_RESULTS_OF_A_SCAN.values()), ids=[*_NOT_THE_RESULTS_OF_A_SCAN])
@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_asks_a_human_without_the_results_of_a_scan(fn, filename, name, payload, tmp_path: Path) -> None:
    _write_sarif(tmp_path, filename, payload)
    out = fn(_ctx(tmp_path))
    assert out.status == ControlStatus.MANUAL_REVIEW_REQUIRED
    assert name in out.reason


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_passes_on_null_results(fn, filename, name, tmp_path: Path) -> None:
    """gitleaks 8.0 and 8.2 write ``null`` for a clean scan, where later versions write ``[]``."""
    _write_sarif(tmp_path, filename, {"runs": [{"results": None}]})
    assert fn(_ctx(tmp_path)).status == ControlStatus.PASS


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_fails_on_an_error_beside_a_run_without_results(fn, filename, name, tmp_path: Path) -> None:
    _write_sarif(tmp_path, filename, {"runs": [{"tool": {}}, *_sarif(errors=1)["runs"]]})
    assert fn(_ctx(tmp_path)).status == ControlStatus.FAIL


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_a_warning_does_not_vouch_for_a_run_without_results(fn, filename, name, tmp_path: Path) -> None:
    """A warning blocks only gitleaks; for the others the unread run still needs a human."""
    _write_sarif(tmp_path, filename, {"runs": [{"tool": {}}, *_sarif(warnings=1)["runs"]]})
    expected = ControlStatus.FAIL if name == "gitleaks" else ControlStatus.MANUAL_REVIEW_REQUIRED
    assert fn(_ctx(tmp_path)).status == expected


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_reads_a_file_with_a_byte_order_mark(fn, filename, name, tmp_path: Path) -> None:
    _write_sarif(tmp_path, filename, {}).write_text(json.dumps(_sarif()), encoding="utf-8-sig")
    assert fn(_ctx(tmp_path)).status == ControlStatus.PASS


@pytest.mark.parametrize("fn, filename, name", _ADAPTERS, ids=lambda x: getattr(x, "__name__", str(x)))
def test_adapter_asks_a_human_about_an_integer_too_long_to_parse(fn, filename, name, tmp_path: Path) -> None:
    _write_sarif(tmp_path, filename, {}).write_text('{"runs": [], "x": ' + "9" * 5_000 + "}", encoding="utf-8")
    assert fn(_ctx(tmp_path)).status == ControlStatus.MANUAL_REVIEW_REQUIRED


# --- OSV-Scanner: every finding is a warning, the score is on the rule -------


def _osv(*scores: object, result: dict | None = None) -> dict:
    """The shape OSV-Scanner writes: one rule and one ``warning`` per vulnerability, ``None`` for no score."""

    ids = [f"GHSA-{i}" for i in range(len(scores))]
    rules = [
        {"id": i} if s is None else {"id": i, "properties": {"security-severity": s}}
        for i, s in zip(ids, scores, strict=True)
    ]
    results = [{"ruleId": i, "level": "warning", "message": {"text": "x"}, **(result or {})} for i in ids]
    return {"runs": [{"tool": {"driver": {"name": "osv-scanner", "rules": rules}}, "results": results}]}


@pytest.mark.parametrize("scores", [("7",), ("9.8",), (10,), ("3.1", "7.5"), (None, "7.5")])
def test_osv_fails_on_a_score_of_seven_or_more(scores, tmp_path: Path) -> None:
    _write_sarif(tmp_path, "osv-scanner.sarif.json", _osv(*scores))
    out = eval_sast_osv_068(_ctx(tmp_path))
    assert out.status == ControlStatus.FAIL
    assert f"GHSA-{len(scores) - 1}" in out.reason
    assert "GHSA-0" not in out.reason or len(scores) == 1


@pytest.mark.parametrize("scores", [(None,), ("6.9", None), ("high",), ("NaN",), ({"a": 1},)])
def test_osv_asks_a_human_about_a_vulnerability_without_a_score(scores, tmp_path: Path) -> None:
    _write_sarif(tmp_path, "osv-scanner.sarif.json", _osv(*scores))
    out = eval_sast_osv_068(_ctx(tmp_path))
    assert out.status == ControlStatus.MANUAL_REVIEW_REQUIRED
    assert f"GHSA-{len(scores) - 1}" in out.reason


def test_osv_passes_below_seven_and_says_how_many(tmp_path: Path) -> None:
    _write_sarif(tmp_path, "osv-scanner.sarif.json", _osv("6.9", "0"))
    out = eval_sast_osv_068(_ctx(tmp_path))
    assert out.status == ControlStatus.PASS
    assert "2 vulnerability ID(s)" in out.reason


@pytest.mark.parametrize("key", ["cvss_score", "security-severity"])
def test_osv_reads_a_score_an_enrichment_step_put_on_the_result(key: str, tmp_path: Path) -> None:
    _write_sarif(tmp_path, "osv-scanner.sarif.json", _osv(None, result={"properties": {key: 9.8}}))
    assert eval_sast_osv_068(_ctx(tmp_path)).status == ControlStatus.FAIL


@pytest.mark.parametrize("driver", [{}, {"rules": "x"}, {"rules": ["x", {"properties": {}}]}])
def test_osv_asks_a_human_when_the_rules_cannot_be_read(driver: dict, tmp_path: Path) -> None:
    doc = {"runs": [{"tool": {"driver": driver}, "results": [{"level": "warning"}]}]}
    _write_sarif(tmp_path, "osv-scanner.sarif.json", doc)
    assert eval_sast_osv_068(_ctx(tmp_path)).status == ControlStatus.MANUAL_REVIEW_REQUIRED


def test_osv_names_five_vulnerabilities_and_counts_the_rest(tmp_path: Path) -> None:
    _write_sarif(tmp_path, "osv-scanner.sarif.json", _osv(*["9.8"] * 7))
    reason = eval_sast_osv_068(_ctx(tmp_path)).reason
    assert "GHSA-4" in reason
    assert "GHSA-5" not in reason
    assert "and 2 more" in reason


# --- O-11: zizmor severity-properties extension -----------------------------

_FIXTURE_ZIZMOR_PROPS = (
    Path(__file__).resolve().parents[1] / "fixtures" / "sarif" / "zizmor-with-zizmor-properties.sarif.json"
)


def test_parse_zizmor_severity_properties_counts(tmp_path: Path) -> None:
    """Helper extracts security_severity_level counts from result.properties."""
    counts, err = _parse_zizmor_severity_properties(_FIXTURE_ZIZMOR_PROPS)
    assert err is None
    assert counts is not None
    # Fixture has 1 Critical, 1 High, 1 Medium, 1 Low; informational and unknown are zero.
    assert counts == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 1,
        "informational": 0,
        "unknown": 0,
    }


def test_parse_zizmor_severity_properties_handles_missing_properties(tmp_path: Path) -> None:
    """SARIF without zizmor properties returns all-zero counts (not None)."""
    p = tmp_path / "plain.sarif.json"
    p.write_text(json.dumps(_sarif(errors=1, warnings=2)), encoding="utf-8")
    counts, err = _parse_zizmor_severity_properties(p)
    assert err is None
    assert counts == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
        "unknown": 0,
    }


def test_parse_zizmor_severity_properties_unknown_value_bucketed(tmp_path: Path) -> None:
    """Unrecognized security_severity_level values are bucketed under 'unknown'."""
    p = tmp_path / "unknown.sarif.json"
    payload = {
        "runs": [
            {
                "tool": {"driver": {"name": "zizmor", "rules": []}},
                "results": [
                    {"level": "warning", "properties": {"security_severity_level": "BogusValue"}},
                    {"level": "warning", "properties": {"security_severity_level": "Critical"}},
                ],
            }
        ]
    }
    p.write_text(json.dumps(payload), encoding="utf-8")
    counts, err = _parse_zizmor_severity_properties(p)
    assert err is None
    assert counts == {
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
        "unknown": 1,
    }


def test_zizmor_adapter_surfaces_severity_properties_in_reason(tmp_path: Path) -> None:
    """eval_sast_zizmor_066 appends non-zero zizmor severity counts to the reason."""
    sast_dir = tmp_path / ".oss-policy-kit" / "evidence" / "sast"
    sast_dir.mkdir(parents=True, exist_ok=True)
    target = sast_dir / "zizmor.sarif.json"
    target.write_text(_FIXTURE_ZIZMOR_PROPS.read_text(encoding="utf-8"), encoding="utf-8")
    out = eval_sast_zizmor_066(_ctx(tmp_path))
    # Fixture has 1 error (template-injection Critical) -> FAIL on error level.
    assert out.status == ControlStatus.FAIL
    assert "zizmor severity properties:" in out.reason
    assert "critical=1" in out.reason
    assert "high=1" in out.reason
    assert "medium=1" in out.reason
    assert "low=1" in out.reason
    # Zero buckets are suppressed.
    assert "informational=" not in out.reason
    assert "unknown=" not in out.reason


def test_zizmor_severity_properties_survive_a_byte_order_mark(tmp_path: Path) -> None:
    target = _write_sarif(tmp_path, "zizmor.sarif.json", {})
    target.write_text(_FIXTURE_ZIZMOR_PROPS.read_text(encoding="utf-8"), encoding="utf-8-sig")
    assert "critical=1" in eval_sast_zizmor_066(_ctx(tmp_path)).reason


def test_zizmor_adapter_omits_severity_block_when_no_properties(tmp_path: Path) -> None:
    """Plain SARIF without zizmor properties leaves the reason unchanged."""
    _write_sarif(tmp_path, "zizmor.sarif.json", _sarif(warnings=1))
    out = eval_sast_zizmor_066(_ctx(tmp_path))
    assert out.status == ControlStatus.PASS
    assert "zizmor severity properties:" not in out.reason
