"""A file over the evidence ceiling is reported by its size, not by what an empty file would mean.

``capped_evidence_text`` reads a file past its ceiling as an empty string. The readers that parse
it then saw no document and said so in their own words: "missing required fields",
"unparseable", "no evidence file". Each one sent the operator to repair a file that was valid.

Every case runs twice. At the ceiling the file is read and earns its normal verdict, which proves
the fixture is valid. One byte over, the reason names the file and its size. The verdict past the
ceiling is the one the control already gave; only what it says has changed.

SARIF has its own, larger ceiling (``MAX_SARIF_BYTES``), because scanner output is bigger than an
attestation. Three controls read SARIF under the evidence ceiling and refused a file that the
SAST-* controls read.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from oss_policy_kit.application.evaluators import _shared as sh
from oss_policy_kit.application.evaluators import ai, cicd, cra, github, governance, supply_chain
from oss_policy_kit.application.input_limits import MAX_EVIDENCE_BYTES, MAX_SARIF_BYTES
from oss_policy_kit.domain.models import ControlStatus, EvalOutcome, utc_now
from oss_policy_kit.infrastructure.aws_ci_parser import AwsCiAnalysis
from oss_policy_kit.infrastructure.azure_pipeline_parser import AzurePipelineAnalysis
from oss_policy_kit.infrastructure.workflow_parser import WorkflowAnalysis, analyze_workflows

EVIDENCE = ".oss-policy-kit/evidence"
DIGEST = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
LIMIT_TEXT = f"exceeding the {MAX_EVIDENCE_BYTES}-byte limit"
GITLEAKS_SARIF = f"{EVIDENCE}/sast/gitleaks.sarif.json"
REVIEW = ControlStatus.MANUAL_REVIEW_REQUIRED


class Case(NamedTuple):
    control: str
    evaluator: Callable[[sh.EvalContext], EvalOutcome]
    path: str
    document: dict[str, Any]
    #: The verdict the valid document earns when it is read.
    read: ControlStatus = ControlStatus.PASS
    #: The verdict past the ceiling, which is the one the control gave before it named the size.
    refused: ControlStatus = REVIEW
    ceiling: int = MAX_EVIDENCE_BYTES


CASES = [
    Case(
        "LLM-218A-PS-001",
        ai.eval_llm_218a_ps_001,
        f"{EVIDENCE}/llm-release-integrity.json",
        {"model_sha": DIGEST, "model_version": "1.2.3"},
    ),
    Case(
        "LLM-218A-RV-001",
        ai.eval_llm_218a_rv_001,
        "renovate.json",
        {"packageRules": [{"matchPackageNames": ["openai"]}]},
    ),
    Case(
        "LLM-AI-ACT-DEV-002",
        ai.eval_llm_ai_act_dev_002,
        f"{EVIDENCE}/ai-system-technical-doc.json",
        {"development_design": "Trained on public data."},
    ),
    Case(
        "MCP-TOOL-HASH-001",
        ai.eval_mcp_tool_hash_001,
        f"{EVIDENCE}/mcp-tool-descriptions.json",
        {"tools": [{"name": "search", "sha256": DIGEST}]},
    ),
    Case(
        "CRA-ART14-COORD-002",
        cra.eval_cra_art14_coord_002,
        f"{EVIDENCE}/disclosure-policy.json",
        {"coordinated_disclosure": True},
    ),
    Case(
        "CISA-SBD-SECRETS-005",
        cra.eval_cisa_sbd_secrets_005,
        GITLEAKS_SARIF,
        {"version": "2.1.0", "runs": [{"results": []}]},
        ceiling=MAX_SARIF_BYTES,
    ),
    Case(
        "GOV-EVIDFRESH-054",
        governance.eval_gov_evidfresh_054,
        f"{EVIDENCE}/org-mfa.json",
        {"attested_at": utc_now().date().isoformat()},
    ),
    Case(
        "OSPS-SCORECARD-V6-001",
        governance.eval_osps_scorecard_v6_001,
        f"{EVIDENCE}/scorecard-osps.json",
        {"conformance": "pass"},
    ),
    Case(
        "BUILD-SBOM-QUAL-003",
        governance.eval_build_sbom_qual_003,
        f"{EVIDENCE}/aws-sbom-artifact.json",
        {"sbom": {"format": "cyclonedx", "digest": f"sha256:{DIGEST}"}},
        refused=ControlStatus.FAIL,
    ),
    Case(
        "WORM-POSTINSTALL-001",
        supply_chain.eval_worm_postinstall_001,
        "package.json",
        {"name": "demo", "version": "1.0.0"},
    ),
    Case(
        "SCA-KEV-001",
        supply_chain.eval_sca_kev_001,
        sh._OSV_SARIF_RELPATH,
        {"version": "2.1.0", "runs": [{"results": [{"ruleId": "CVE-2026-1", "properties": {"kev": False}}]}]},
        ceiling=MAX_SARIF_BYTES,
    ),
    Case(
        "SCA-EPSS-001",
        supply_chain.eval_sca_epss_001,
        sh._OSV_SARIF_RELPATH,
        {"version": "2.1.0", "runs": [{"results": [{"ruleId": "CVE-2026-1", "properties": {"epss": 0.01}}]}]},
        ceiling=MAX_SARIF_BYTES,
    ),
    Case(
        "SAST-SEMGREP-064",
        cicd.eval_sast_semgrep_064,
        f"{EVIDENCE}/sast-semgrep.json",
        {"schema_version": f"{sh._SAST_SEMGREP_SCHEMA_PREFIX}v1", "status": "timeout"},
        read=REVIEW,
    ),
]


def _ctx(root: Path, **over: object) -> sh.EvalContext:
    kwargs: dict[str, object] = {
        "repo_root": root,
        "profile_id": "github-level-1",
        "workflows": WorkflowAnalysis(),
        "azure_pipelines": AzurePipelineAnalysis(),
        "aws_ci": AwsCiAnalysis(),
        "scorecard": None,
    }
    kwargs.update(over)
    return sh.EvalContext(**kwargs)  # type: ignore[arg-type]


def _write(root: Path, relpath: str, document: dict[str, Any], *, size: int) -> Path:
    """Write *document* padded to exactly *size* bytes; trailing spaces are legal JSON."""

    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(document).encode("utf-8").ljust(size, b" "))
    assert path.stat().st_size == size
    return path


def _repository_for(case: Case, root: Path) -> sh.EvalContext:
    if case.control == "MCP-TOOL-HASH-001":
        (root / ".mcp").mkdir()
    return _ctx(root)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.control)
def test_a_file_at_the_ceiling_is_read(case: Case, tmp_path: Path) -> None:
    ctx = _repository_for(case, tmp_path)
    _write(tmp_path, case.path, case.document, size=case.ceiling)

    outcome = case.evaluator(ctx)

    assert outcome.status is case.read
    assert "-byte limit" not in outcome.reason


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.control)
def test_a_file_over_the_ceiling_is_reported_by_its_size(case: Case, tmp_path: Path) -> None:
    ctx = _repository_for(case, tmp_path)
    path = _write(tmp_path, case.path, case.document, size=case.ceiling + 1)

    outcome = case.evaluator(ctx)

    assert outcome.status is case.refused
    assert f"exceeding the {case.ceiling}-byte limit" in outcome.reason
    assert f"under the {case.ceiling // (1024 * 1024)} MiB limit" in outcome.remediation
    assert path.name in outcome.reason
    assert str(tmp_path) not in outcome.reason
    assert outcome.evidence_sources == [str(path.resolve())]


@pytest.mark.parametrize(
    ("evaluator", "path", "result"),
    [
        (supply_chain.eval_sca_kev_001, sh._OSV_SARIF_RELPATH, {"properties": {"kev": True}}),
        (supply_chain.eval_sca_epss_001, sh._OSV_SARIF_RELPATH, {"properties": {"epss_score": 0.97, "cvss": 9.8}}),
        (cra.eval_cisa_sbd_secrets_005, GITLEAKS_SARIF, {}),
    ],
    ids=["SCA-KEV-001", "SCA-EPSS-001", "CISA-SBD-SECRETS-005"],
)
def test_a_finding_in_a_sarif_over_the_evidence_ceiling_fails_the_control(
    evaluator: Callable[[sh.EvalContext], EvalOutcome], path: str, result: dict[str, Any], tmp_path: Path
) -> None:
    """A large scan is the one most likely to hold a finding, and it was sent to manual review."""

    document = {"version": "2.1.0", "runs": [{"results": [{"ruleId": "CVE-2021-44228", **result}]}]}
    _write(tmp_path, path, document, size=MAX_EVIDENCE_BYTES + 1)

    assert evaluator(_ctx(tmp_path)).status is ControlStatus.FAIL


def test_a_stale_file_still_fails_beside_an_oversized_one(tmp_path: Path) -> None:
    """Naming the size must not soften a verdict another file already earned."""

    old = (utc_now().date() - timedelta(days=4000)).isoformat()
    _write(tmp_path, f"{EVIDENCE}/a-big.json", {"attested_at": old}, size=MAX_EVIDENCE_BYTES + 1)
    _write(tmp_path, f"{EVIDENCE}/z-old.json", {"attested_at": old}, size=200)

    outcome = governance.eval_gov_evidfresh_054(_ctx(tmp_path))

    assert outcome.status is ControlStatus.FAIL
    assert "z-old.json" in outcome.reason


def test_a_readable_update_config_still_answers_beside_an_oversized_one(tmp_path: Path) -> None:
    _write(tmp_path, ".github/dependabot.yml", {"version": 2}, size=MAX_EVIDENCE_BYTES + 1)
    _write(tmp_path, "renovate.json", {"matchPackageNames": ["openai"]}, size=100)

    outcome = ai.eval_llm_218a_rv_001(_ctx(tmp_path))

    assert outcome.status is ControlStatus.PASS
    assert "renovate.json" in outcome.reason


def test_a_documented_disclosure_policy_still_passes_beside_an_oversized_file(tmp_path: Path) -> None:
    (tmp_path / "SECURITY.md").write_text("# Security\n\n## Coordinated disclosure\n\nMail us.\n", encoding="utf-8")
    _write(tmp_path, f"{EVIDENCE}/disclosure-policy.json", {}, size=MAX_EVIDENCE_BYTES + 1)

    assert cra.eval_cra_art14_coord_002(_ctx(tmp_path)).status is ControlStatus.PASS


def test_an_oversized_provenance_file_is_named_and_the_workflow_signal_still_passes(tmp_path: Path) -> None:
    """GH-PROV-023 passes on the workflow alone, and asked for a file that was already there."""

    workflow = tmp_path / ".github" / "workflows" / "release.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "on: push\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/attest-build-provenance@v1\n",
        encoding="utf-8",
    )
    ctx = _ctx(tmp_path, workflows=analyze_workflows(tmp_path))
    before = github.eval_gh_prov_023(ctx)
    document = {"verification": {"transparency_log_inclusion": True}}
    _write(tmp_path, f"{EVIDENCE}/github-provenance-artifact.json", document, size=MAX_EVIDENCE_BYTES + 1)

    outcome = github.eval_gh_prov_023(ctx)

    assert before.status is outcome.status is ControlStatus.PASS
    assert not any(LIMIT_TEXT in warning for warning in before.operational_warnings)
    assert any(LIMIT_TEXT in warning for warning in outcome.operational_warnings)
