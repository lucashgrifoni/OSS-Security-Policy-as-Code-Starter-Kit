"""Shared imports, constants, helpers, and EvalContext for the evaluators package.

Extracted verbatim from the former monolithic ``evaluators.py`` (M8). Re-exports
every top-level name via ``__all__`` so family modules can ``from ._shared import *``
and keep identical behavior with no body changes.
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import json
import math
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, NamedTuple, cast

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from oss_policy_kit.adapters.scorecard_json import ScorecardBundle, checks_as_map
from oss_policy_kit.application.evaluators_common import (
    DIGEST_PLACEHOLDER_REASON as _DIGEST_PLACEHOLDER_REASON,
)
from oss_policy_kit.application.evaluators_common import (
    INVALID_DIGEST_REASON as _INVALID_DIGEST_REASON,
)
from oss_policy_kit.application.evaluators_common import (
    as_mapping,
    capped_evidence_text,
    oversized_evidence_outcome,
    strip_yaml_comments,
)
from oss_policy_kit.application.evaluators_common import (
    evidence_is_api_backed as _evidence_is_api_backed,
)
from oss_policy_kit.application.evaluators_common import (
    evidence_placeholder_outcome as _evidence_placeholder_outcome,
)
from oss_policy_kit.application.evaluators_common import (
    is_valid_sha256_digest as _is_valid_sha256_digest,
)
from oss_policy_kit.application.evaluators_common import (
    validate_json_evidence as _validate_json_evidence,
)
from oss_policy_kit.application.evidence_loading import load_evidence_schema
from oss_policy_kit.application.evidence_placeholders import has_placeholder_values, is_placeholder_digest
from oss_policy_kit.application.input_limits import (
    BAD_INPUT_ERRORS,
    MAX_CI_CONFIG_BYTES,
    MAX_EVIDENCE_BYTES,
    MAX_JSON_DEPTH,
    MAX_SARIF_BYTES,
    bad_input_detail,
    max_json_nesting_depth,
    overexpanded_reason,
    oversize_reason,
    safe_load,
)
from oss_policy_kit.application.input_limits import (
    _advance_json_string as _advance_json_string_impl,
)
from oss_policy_kit.application.insights_evidence import InsightsEvidence
from oss_policy_kit.domain.models import ControlStatus, EvalOutcome, EvidenceCollectionMethod, utc_now
from oss_policy_kit.infrastructure.aws_ci_parser import AwsCiAnalysis
from oss_policy_kit.infrastructure.azure_pipeline_parser import AzurePipelineAnalysis
from oss_policy_kit.infrastructure.gitlab_ci_parser import GitLabCiAnalysis
from oss_policy_kit.infrastructure.source_text import decode_source, decode_source_detail
from oss_policy_kit.infrastructure.workflow_parser import WorkflowAnalysis
from oss_policy_kit.infrastructure.yaml_io import load_yaml_file

_DOT_MCP_JSON = ".mcp.json"
_GITHUB_DIR = ".github"
_KIT_DIR = ".oss-policy-kit"
_MAILTO = "mailto:"
_MCP_JSON = "mcp.json"
_PACKAGE_JSON = "package.json"
_PYPROJECT_TOML = "pyproject.toml"
_README_MD = "README.md"
_REQUIREMENTS_TXT = "requirements.txt"
_POETRY_LOCK = "poetry.lock"
_SECURITY_AT = "security@"
_SECURITY_MD = "SECURITY.md"

NO_AZURE_PIPELINES_REASON = "No Azure pipeline files present."
NO_AWS_BUILDSPEC_REASON = "No AWS buildspec files present in supported paths."
_STRICT_AWS_SECRET_PROFILE_IDS = frozenset(
    {
        "aws-level-2",
        "aws-release-hardening-2",
        "aws-level-3",
        "aws-release-hardening-3",
    }
)
_STRICT_AWS_CODEBUILD_PROJECT_PROFILE_IDS = frozenset({"aws-level-3", "aws-release-hardening-3"})
_EVIDENCE_MAX_AGE_DAYS: int = 90
_EVIDENCE_EXPIRY_WARN_DAYS: int = 14
_KEYWORD_CI_SIGNAL_WARN = (
    "Signal detected via keyword match; verify in CI execution logs or add platform evidence for hard-gate use."
)
_SUPPLEMENTAL_SIGNAL_WARN = (
    "Signal came from supplemental evidence only; "
    "prefer in-repo workflow evidence or API-backed collection for hard gates."
)
_REQUIRED_BRANCH_PROTECTION_FLAGS = (
    "require_pull_request_reviews",
    "dismiss_stale_reviews",
    "require_status_checks",
    "enforce_admins",
    "restrict_force_push",
)

#: How many findings a failing control names before its reason states the remainder.
#:
#: Four controls used to report ``findings[0]`` and nothing else, so a repository with
#: nine unpinned action references was told about one. The verdict was right and the
#: evidence understated the remediation work by eight, which for a tool whose product is
#: audit evidence is the wrong kind of incomplete: the operator fixes the named one,
#: re-runs, and is handed the next. The cap exists so a repository with hundreds of
#: violations does not turn one control into a wall of text; the count in the reason is
#: what keeps the capped list honest about what it left out.
EVIDENCE_PREVIEW_LIMIT = 5


def unchecked_workflow_paths(workflows: Any) -> list[str]:
    """The workflows :func:`unchecked_workflows_note` names, as evidence references.

    The note is prose. A control that says "this run could not read ci.yml" and hands back
    no evidence reference has told a human and not told a consumer, and the consumer is who
    the JSON and the SARIF are for. `CI-PIN-008` carries the path in exactly this case;
    the four controls that keep a FAIL and append the note did not.

    Reads the same two lists as the note, in the same order, so the sentence and the
    references cannot drift apart. A test asserts they name the same files.
    """

    paths = [p for p, _ in getattr(workflows, "parse_errors", ()) or ()]
    paths += list(getattr(workflows, "unread_paths", ()) or ())
    seen: dict[str, None] = {}
    for path in sorted(paths, key=lambda p: p.name):
        seen.setdefault(str(path.resolve()), None)
    return list(seen)


def unchecked_workflows_note(workflows: Any) -> str:
    """A clause naming the workflows a run could not read, to append to an absence claim.

    ``unread_workflow_degradation`` is the right answer when the claim being withdrawn is a
    PASS: the control cannot tell, and `manual-review-required` says so. It is the wrong answer
    when the claim is a FAIL. Withdrawing there takes a failure out of ``--fail-on fail``, and
    for the adopter who genuinely lacks the control AND has one unreadable workflow, that turns
    a red pipeline green. ``decode_source`` wrote the rule down while fixing a related bug:
    turning a red pipeline green is not a smaller mistake than a wrong verdict, it is a larger
    one.

    So a FAIL keeps its verdict and stops overstating its reach. ``SEC-DEPREV-011`` said "No
    dependency-review-action detected in workflows" about a repository whose `deps.yml` runs
    exactly that action and would not parse. The FAIL was the safe answer; the sentence was
    not true.

    Covers both ways a workflow goes unchecked, which are separate lists for a reason.
    ``parse_errors`` means the bytes were read and the YAML did not parse, so a structural
    check saw nothing in it. ``unread_paths`` means nothing was read at all. A control stating
    an absence is equally wrong about either.

    Returns ``""`` when every workflow was read, which is every ordinary target.
    """

    names = sorted(
        {p.name for p, _ in getattr(workflows, "parse_errors", ()) or ()}
        | {p.name for p in getattr(workflows, "unread_paths", ()) or ()}
    )
    if not names:
        return ""
    listed = ", ".join(names[:EVIDENCE_PREVIEW_LIMIT])
    remainder = len(names) - EVIDENCE_PREVIEW_LIMIT
    if remainder > 0:
        listed = f"{listed} and {remainder} more"
    return f" This run could not read {listed}, so the result does not cover {'them' if len(names) > 1 else 'it'}."


def unread_workflow_degradation(
    workflows: Any,
    *,
    claim: str,
    remediation: str,
) -> EvalOutcome | None:
    """Refuse to claim absence when some workflow was never read.

    ADR-045: a control that cannot read its evidence answers ``manual-review-required``, and
    it answers that everywhere rather than in the places somebody remembered. A file refused
    by the size cap is not a file that parsed badly -- nothing in it was seen, so a sentence
    like "no X detected in workflows" is a statement about something the control did not
    check.

    This exists because the size cap introduced a second meaning for "this file did not make
    it through", and the controls that predate it read the older, narrower one. Measured
    before the fix: the same repository with the same dangerous workflow reported
    ``pull_request_target detected`` at 131 bytes and ``No pull_request_target detected`` with
    ``--fail-on fail`` exiting 0 at 1.4 MiB, with only the file's padding changed.

    Returns ``None`` when every workflow was read, which is every ordinary target -- so a
    caller that adds this check keeps its existing behaviour untouched.
    """

    unread = getattr(workflows, "unread_paths", None)
    if not unread:
        return None
    names = ", ".join(sorted({p.name for p in unread}))
    return EvalOutcome(
        status=ControlStatus.MANUAL_REVIEW_REQUIRED,
        reason=(
            f"{claim} could not be established: {names} was not read "
            "(refused by the input size cap, or unreadable), so its contents were never scanned."
        ),
        remediation=remediation,
        evidence_sources=[str(p.resolve()) for p in unread],
        confidence="low",
    )


def preview_evidence_paths(paths: Iterable[Path], limit: int = EVIDENCE_PREVIEW_LIMIT) -> list[str]:
    """Resolved evidence paths, de-duplicated in first-seen order and capped at ``limit``.

    Several findings can share one file -- ``broad_job_permissions`` records one entry per
    job -- and repeating that file in the reference list is noise rather than evidence.
    First-seen order is stable because the workflow walk is sorted.
    """

    seen: dict[str, None] = {}
    for path in paths:
        seen.setdefault(str(path.resolve()), None)
        if len(seen) >= limit:
            break
    return list(seen)


def _branch_protection_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-branch-protection.schema.json")


def _rulesets_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-github-rulesets.schema.json")


def _environment_protection_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-github-environment-protection.schema.json")


def _secret_scanning_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-github-secret-scanning.schema.json")


def _release_immutability_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-github-release-immutability.schema.json")


def _actions_policy_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-github-actions-policy.schema.json")


def _azure_branch_policies_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-azure-branch-policies.schema.json")


def _azure_pipeline_governance_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-azure-pipeline-governance.schema.json")


def _azure_sbom_artifact_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-azure-sbom-artifact.schema.json")


def _azure_provenance_artifact_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-azure-provenance-artifact.schema.json")


_AZURE_BP_SUPPORT_KEYS = frozenset({"policies_api_reachable"})
_AZURE_GOV_SUPPORT_KEYS = frozenset(
    {
        "pipelines_api_reachable",
        "environments_api_reachable",
        "service_endpoints_api_verified",
        "environment_approval_checks_observable",
    }
)


def _azure_branch_policies_api_support_complete(data: dict[str, Any]) -> bool:
    sup = data.get("posture_support")
    if not isinstance(sup, dict):
        return False
    return _AZURE_BP_SUPPORT_KEYS.issubset(sup.keys()) and all(sup.get(k) is True for k in _AZURE_BP_SUPPORT_KEYS)


def _azure_pipeline_governance_api_support_complete(data: dict[str, Any]) -> bool:
    sup = data.get("posture_support")
    if not isinstance(sup, dict):
        return False
    return _AZURE_GOV_SUPPORT_KEYS.issubset(sup.keys()) and all(sup.get(k) is True for k in _AZURE_GOV_SUPPORT_KEYS)


def _aws_codebuild_project_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-aws-codebuild-project.schema.json")


def _aws_codepipeline_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-aws-codepipeline.schema.json")


def _aws_sbom_artifact_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-aws-sbom-artifact.schema.json")


def _aws_provenance_artifact_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-aws-provenance-artifact.schema.json")


def _github_provenance_artifact_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-github-provenance-artifact.schema.json")


def _gitlab_mr_rules_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-gitlab-mr-rules.schema.json")


def _audit_log_streaming_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-audit-log-streaming.schema.json")


def _runner_groups_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-runner-groups.schema.json")


def _release_archival_policy_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-release-archival-policy.schema.json")


def _ai_agent_baseline_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-ai-agent-baseline.schema.json")


def _disclosure_policy_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-disclosure-policy.schema.json")


@dataclass(slots=True)
class EvalContext:
    """Inputs for a single control evaluation."""

    repo_root: Path
    profile_id: str
    workflows: WorkflowAnalysis
    azure_pipelines: AzurePipelineAnalysis
    aws_ci: AwsCiAnalysis
    scorecard: ScorecardBundle | None
    verbose_emit: Callable[[str], None] | None = None
    #: Max age (days) before evidence JSON under .oss-policy-kit/evidence is considered stale
    #: by GOV-EVIDFRESH-054. Override per invocation to tighten or relax freshness requirements.
    evidence_max_age_days: int = 90
    #: GitLab CI pipeline analysis (v5.9.0). Default empty so existing call sites and
    #: test fixtures stay valid without an explicit constructor argument.
    gitlab_ci: GitLabCiAnalysis = field(default_factory=GitLabCiAnalysis)
    #: Parsed, structurally validated Security Insights evidence for the target (ADR-033).
    #: Default None: only populated when ``evaluate --use-insights-evidence`` is set. When
    #: None, no control consumes self-reported Insights signals (clone-only verdicts stand).
    insights_evidence: InsightsEvidence | None = None
    #: ADR-028 (opt-in, default off): when True, a control whose pass is anchored on a
    #: verified attestation record (e.g. PROV-VERIFY-061) resolves to ATTESTED instead of
    #: PASS. Only set by ``evaluate --enable-attested``; never relaxes a FAIL/MRR outcome.
    enable_attested: bool = False


def insights_self_attested_outcome(
    ctx: EvalContext,
    *,
    control_label: str,
    remediation: str,
) -> EvalOutcome | None:
    """Lift a clone-only ``manual-review-required`` disclosure verdict to a
    ``SELF_ATTESTED`` PASS when the target's Security Insights file self-declares an
    inbound vulnerability-reporting channel (ADR-033, opt-in via ``--use-insights-evidence``).

    Returns ``None`` when the wiring is off (no evidence in ``ctx``) or the file
    declares no channel — the caller then keeps its clone-only verdict.

    Call this ONLY on a ``manual-review-required`` path. A self-report must never
    override a deterministic ``FAIL`` and must never relabel an evidence-backed
    ``PASS``; the allowlisted controls (GOV-DISC-013, CRA-ART14-COORD-002,
    GOV-DISC-065) consult it only where the clone yields no signal.
    """

    evidence = ctx.insights_evidence
    if evidence is None or not evidence.declares_vulnerability_reporting_channel():
        return None
    return EvalOutcome(
        status=ControlStatus.SELF_ATTESTED,
        reason=(
            f"{control_label} self-attested via the project's Security Insights file "
            f"({evidence.source_rel}): accepts-vulnerability-reports is declared with a "
            "reporting channel. Provenance: self-reported — NOT independently verified from "
            "the clone, consumed only because --use-insights-evidence is set."
        ),
        remediation=remediation,
        evidence_sources=[f"{evidence.source_rel} (self-reported)"],
        confidence="low",
        extra={"provenance": "self-reported", "insights_source": evidence.source_rel},
    )


def _exists_ci_readme(repo: Path) -> bool:
    p = repo / _GITHUB_DIR / "workflows" / _README_MD
    return p.is_file()


def _has_changelog(repo: Path) -> bool:
    """Case-insensitive on purpose: a changelog is a convention, not a platform contract.

    No forge assigns meaning to this filename, every changelog tool accepts either casing,
    and matching case-sensitively made the answer depend on the filesystem -- `changelog.md`
    counted on Windows and did not on the Linux runner.
    """

    candidates = (
        (repo, "CHANGELOG.md"),
        (repo, "CHANGES.md"),
        (repo / "docs", "CHANGELOG.md"),
        (repo / _GITHUB_DIR, "RELEASE.md"),
    )
    return any(_file_named_any_case(directory, name) is not None for directory, name in candidates)


# Build-instructions signal (OSPS-DO-07): a build-tool entrypoint, a dedicated
# INSTALL file, or a build/install/development section heading in a doc.
_BUILD_TOOL_FILES = (
    "Makefile",
    "makefile",
    "GNUmakefile",
    "Taskfile.yml",
    "Taskfile.yaml",
    "justfile",
    "Justfile",
    "noxfile.py",
    "tox.ini",
    "Earthfile",
    "build.sh",
    "INSTALL",
    "INSTALL.md",
)
_BUILD_DOC_CANDIDATES = (
    "README.md",
    "README.rst",
    "README.txt",
    "CONTRIBUTING.md",
    "docs/INSTALL.md",
    "docs/building.md",
    "docs/build.md",
    "docs/development.md",
)
_BUILD_HEADING_PATTERN = re.compile(
    r"(?im)^[^\S\n]{0,3}#{1,6}[^\S\n]*"
    r"(building|build from source|installation|install(?:ing| from source)?|"
    r"from source|compiling|compile|development setup|getting started|setup|how to build)\b"
)


def _has_build_instructions(repo: Path) -> bool:
    """Signal (OSPS-DO-07): does the clone document how to build from source?

    True when a build-tool entrypoint exists (Makefile/Taskfile/justfile/nox/tox/...),
    a dedicated INSTALL file is present, or a README/CONTRIBUTING/docs file carries a
    build/install/development section heading. Filesystem-only, best-effort (signal grade).
    """
    if any((repo / name).is_file() for name in _BUILD_TOOL_FILES):
        return True
    candidates = [repo / rel for rel in _BUILD_DOC_CANDIDATES]
    candidates.append(repo / _GITHUB_DIR / "CONTRIBUTING.md")
    for path in candidates:
        if not path.is_file():
            continue
        try:
            text = capped_repo_text(path)
        except OSError:
            continue
        if _BUILD_HEADING_PATTERN.search(text):
            return True
    return False


def _has_license(repo: Path) -> bool:
    for p in repo.iterdir():
        if not p.is_file():
            continue
        n = p.name.lower()
        if n.startswith("license") or n == "copying":
            return True
    return False


def _dir_entries(directory: Path) -> dict[str, Path]:
    """Files directly inside *directory*, keyed by their exact name on disk.

    Empty when the directory cannot be listed, which is the same answer a missing file
    gives -- callers decide what that means for their control.
    """

    try:
        return {p.name: p for p in sorted(directory.iterdir()) if p.is_file()}
    except OSError:
        return {}


def _file_named_exactly(directory: Path, name: str) -> Path | None:
    """The file called *name*, matched case-sensitively on every filesystem.

    ``(directory / name).is_file()`` cannot promise this. NTFS and APFS answer without
    regard to case, so a repository holding `codeowners` was told it had one on the
    maintainer's laptop and told it had none on the Linux runner gating the same pull
    request -- a verdict that depended on where the kit ran, which is the one thing a
    verdict may not depend on. Listing the directory gives the same answer everywhere.
    """

    return _dir_entries(directory).get(name)


def _file_named_any_case(directory: Path, name: str) -> Path | None:
    """The file called *name* ignoring case, on every filesystem -- Linux included.

    The counterpart of ``_file_named_exactly``, for names the platform itself matches
    without regard to case. Same reason, opposite direction: on a case-sensitive
    filesystem a bare ``.is_file()`` under-reports, and the answer again depends on the
    host rather than on the repository.

    Deterministic when several casings exist at once (possible on Linux): entries are
    sorted, so the first is always the same one.
    """

    lowered = name.lower()
    for entry_name, path in _dir_entries(directory).items():
        if entry_name.lower() == lowered:
            return path
    return None


def _codeowners_file(repo: Path) -> Path | None:
    """Return the CODEOWNERS path GitHub would use, or ``None`` when there is none.

    GitHub looks in ``.github/``, the repository root and ``docs/``, in that order, and uses
    the first file it finds -- the rest are ignored entirely. The order is part of the
    answer, not a detail: a repository holding a working ``.github/CODEOWNERS`` and an empty
    one at the root has code owners, because GitHub never reads the second file.
    """

    for directory in (repo / _GITHUB_DIR, repo, repo / "docs"):
        found = _file_named_exactly(directory, "CODEOWNERS")
        if found is not None:
            return found
    return None


def _read_security(repo: Path) -> str | None:
    for name in (_SECURITY_MD, "security.md"):
        p = repo / name
        if p.is_file():
            return capped_repo_text(p)
    return None


def _has_placeholder_security_contact(text: str) -> bool:
    lower = text.lower()
    markers = (
        "update this file with a working contact",
        "placeholder",
        "todo",
        "tbd",
    )
    return any(marker in lower for marker in markers)


_CODEQL_ACTION_PATTERNS = (
    "github/codeql-action/analyze",
    "github/codeql-action/autobuild",
    "github/codeql-action/init",
)


def _gov_disc_013_private_reporting_signals(lower: str) -> bool:
    """Return True when SECURITY.md text strongly suggests a private reporting path."""

    if any(
        k in lower
        for k in (
            _SECURITY_AT,
            _MAILTO,
            "private vulnerability reporting",
            "report a vulnerability",
            "private report via github",
            "hackerone",
            "bugcrowd",
            "huntr",
        )
    ):
        return True
    # GitHub Security Advisories wording alone is not a private channel; require explicit private-reporting context.
    ghsa = "github security advis" in lower
    if ghsa and any(
        p in lower
        for p in (
            "private report",
            "report privately",
            "privately report",
            "private vulnerability",
            "do not open a public issue",
            "before public disclosure",
            _SECURITY_AT,
            _MAILTO,
        )
    ):
        return True
    disclosure_en = "responsible disclosure" in lower or "coordinated disclosure" in lower
    if disclosure_en and any(x in lower for x in ("privat", "privad", _MAILTO, _SECURITY_AT, "canal")):
        return True
    # Portuguese: inequivocal private / coordinated reporting phrasing
    if any(
        phrase in lower
        for phrase in (
            "canal privado",
            "relatorio privado",
            "relatório privado",
            "reporte privado",
            "relato privado",
            "reporte responsável",
            "reporte responsavel",
        )
    ):
        return True
    div_pt = "divulgacao responsavel" in lower or "divulgação responsável" in lower
    return div_pt and any(x in lower for x in ("privad", "privat", "canal", "email", _MAILTO, _SECURITY_AT))


#: The ``release:`` key at the start of a line, with the repetitions BOUNDED.
#:
#: This was ``(^|\n)\s*release\s*:`` and it was quadratic, because ``\s`` matches a newline:
#: on a document of N blank lines the engine tries the anchor at each line start and walks
#: the whitespace of every line before it. Measured on this tree, CPU time for one search
#: over a document of blank lines:
#:
#:      8000 lines    58.59 ms     16000 lines   429.69 ms   x7.33
#:     32000 lines  1796.88 ms     64000 lines  7156.25 ms   x3.98
#:
#: End to end that is roughly 648 seconds for a 900 KiB workflow, INSIDE the 1 MiB cap --
#: so the cap did not help, because quadratic cost arrives long before a size limit does.
#: The bounded form costs 1.22 ms at 64000 lines, 5860x less, and the curve is x1.95.
#:
#: Two earlier sweeps reported this file clean. The first filtered on the MULTILINE flag,
#: and this pattern carried neither the flag nor the inline ``(?m)`` -- it anchored with an
#: explicit newline alternation instead. The second only looked at module-level literals,
#: and this one was built inline inside the function below. It is a module constant now so
#: that both shapes of sweep can see it.
#:
#: Equivalence is not an argument here, it is measured: over 60000 generated documents whose
#: alphabet includes form feed, vertical tab, no-break space, em space and CRLF, the two
#: patterns agree on every one. A narrower ``[ \t]*`` would have diverged on those.
_RELEASE_KEY_RE = re.compile(r"(?m)^[^\S\n]{0,40}release[^\S\n]{0,20}:")


def _github_workflow_raw_suggests_release_or_deploy(raw: str) -> bool:
    """Whether a workflow looks like it releases or deploys, from its text.

    Comments blanked: this decides applicability for BUILD-SBOM-QUAL-003, which the derived
    sweep caught moving FAIL -> UNKNOWN on three platforms when a single comment was added.
    """

    stripped = strip_yaml_comments(raw)
    lower = stripped.lower()
    if _RELEASE_KEY_RE.search(stripped) or re.search(r"\bon\s*:\s*release\b", lower):
        return True
    push_main = "push" in lower and ("branches:" in lower or "branches :" in lower)
    push_main = push_main and ("main" in lower or "master" in lower)
    deploy_keywords = (
        "publish",
        "deploy",
        "upload-release-asset",
        "gh release",
        "npm publish",
        "pypa/gh-action-pypi-publish",
        "actions/create-release",
    )
    return push_main and any(k in lower for k in deploy_keywords)


def _any_github_workflow_suggests_release_or_deploy(ctx: EvalContext) -> bool:
    for p in ctx.workflows.workflow_paths:
        with contextlib.suppress(OSError):
            if _github_workflow_raw_suggests_release_or_deploy(capped_repo_text(p)):
                return True
    return False


_LONG_LIVED_CLOUD_SECRET_SNIPPETS: tuple[str, ...] = (
    "${{ secrets.AWS_SECRET_ACCESS_KEY }}",
    "${{ secrets.AWS_ACCESS_KEY_ID }}",
    "${{ secrets.AZURE_CLIENT_SECRET }}",
    "${{ secrets.GCP_SA_KEY }}",
)


def _workflow_text_has_long_lived_cloud_secret(text: str) -> bool:
    lower = text.lower()
    for snippet in _LONG_LIVED_CLOUD_SECRET_SNIPPETS:
        if snippet.lower() in lower:
            return True
    for m in re.finditer(r"\$\{\{\s*secrets\.(\w+)\s*\}\}", text):
        name_u = m.group(1).upper()
        for frag in ("SECRET_KEY", "CLIENT_SECRET", "SA_KEY", "ACCESS_KEY"):
            if frag in name_u:
                return True
    return False


_REUSABLE_WORKFLOW_USES_LINE = re.compile(
    r"^[^\S\n]*uses:\s*([^\s#]+)",
    re.MULTILINE | re.IGNORECASE,
)


def _reusable_workflow_ref_has_full_sha(ref: str) -> bool:
    r = ref.strip().strip("'\"")
    if ".github/workflows" not in r.lower():
        return True
    if "@" not in r:
        return False
    _prefix, pin = r.rsplit("@", 1)
    return bool(re.fullmatch(r"[0-9a-f]{40}", pin.strip().lower()))


def _iter_workflow_jobs(doc: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``(job_name, job_dict)`` for every job in a workflow document."""

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return
    for job_name, job in jobs.items():
        if isinstance(job, dict):
            yield str(job_name), job


def _job_uses_locations(job_name: str, job: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return ``(job_name, step_label, uses)`` tuples for one job (job-level + step-level)."""

    out: list[tuple[str, str, str]] = []
    ju = job.get("uses")
    if isinstance(ju, str):
        out.append((job_name, "job", ju.strip()))
    steps = job.get("steps")
    if not isinstance(steps, list):
        return out
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        su = step.get("uses")
        if not isinstance(su, str):
            continue
        label = step.get("name") if isinstance(step.get("name"), str) else None
        out.append((job_name, label or f"step[{idx}]", su.strip()))
    return out


def _iter_structured_workflow_uses_with_location(
    doc: dict[str, Any],
) -> list[tuple[str, str, str]]:
    """Return ``(job_name, step_label, uses)`` for every structural ``uses:`` string.

    ``step_label`` is ``job`` when the ``uses`` is at the job level, or the step ``name``/``uses``
    identifier when at the step level. This lets evaluators report exact workflow locations
    without re-parsing raw text.
    """

    out: list[tuple[str, str, str]] = []
    for job_name, job in _iter_workflow_jobs(doc):
        out.extend(_job_uses_locations(job_name, job))
    return out


def _iter_structured_workflow_uses_strings(doc: dict[str, Any]) -> list[str]:
    return [uses for _job, _label, uses in _iter_structured_workflow_uses_with_location(doc)]


def _reusable_workflow_uses_from_strings(uses_values: list[str]) -> list[str]:
    return [u for u in uses_values if ".github/workflows" in u.lower()]


def _parse_branch_protection_evidence(evidence: Path) -> EvalOutcome:
    """Validate and interpret a branch-protection evidence file."""
    # `capped_evidence_text` returns "" past the ceiling, which parses as `null` and used to
    # fall into the non-object branch below: a valid file one byte over 5 MiB was reported as
    # "root must be a JSON object". Say what is actually wrong, as `validate_json_evidence` does.
    oversize = oversize_reason(evidence, MAX_EVIDENCE_BYTES, label="Branch protection evidence")
    if oversize is not None:
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=oversize,
            remediation=(
                "Keep .oss-policy-kit/evidence/branch-protection.json under the 5 MiB evidence "
                "limit; regenerate it per the evidence schema."
            ),
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )
    try:
        data = json.loads(capped_evidence_text(evidence) or "null")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            # M-002: `str(OSError)` appends the filename it was handed, and by here that
            # filename is the caller's fully resolved path -- so `{exc}` would print the
            # adopter's home directory and OS account name in a reason the report renders
            # verbatim. `bad_input_detail` is the project's path-free rendering of a read
            # failure. This reader feeds PLAT-BRPROT-015 and all four SLSA-SRC-* controls,
            # so the leak had five ways out.
            reason=f"Branch protection evidence file is unreadable or invalid JSON: {bad_input_detail(exc)}.",
            remediation="Fix or regenerate .oss-policy-kit/evidence/branch-protection.json per the evidence schema.",
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )

    if not isinstance(data, dict):
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason="Branch protection evidence file root must be a JSON object.",
            remediation="Regenerate the file following reports/schema/evidence-branch-protection.schema.json.",
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )

    try:
        Draft202012Validator(_branch_protection_schema()).validate(data)
    except ValidationError as exc:
        loc = "/".join(str(p) for p in exc.absolute_path) if exc.absolute_path else "root"
        # ADR-045: the two branches above already answer `manual-review-required` for a file
        # this reader cannot use; a schema violation is the same kind of fact and now agrees
        # with them. `--fail-on degraded` is how an operator makes it block.
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=(
                f"Branch protection evidence does not match evidence-branch-protection.schema.json: {exc.message} "
                f"(at {loc})"
            ),
            remediation=(
                "Regenerate the file using reports/schema/evidence-branch-protection.schema.json "
                "or the packaged copy under src/oss_policy_kit/data/schema/."
            ),
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )

    ph_bp = has_placeholder_values(data)
    blocked_bp = _evidence_placeholder_outcome(evidence, ph_bp)
    if blocked_bp is not None:
        return blocked_bp

    protections = data["protections"]
    assert isinstance(protections, dict)
    ecm = EvidenceCollectionMethod.LIVE if _evidence_is_api_backed(data) else EvidenceCollectionMethod.MANUAL
    evidence_origin = "confirmed via live collection metadata" if ecm is EvidenceCollectionMethod.LIVE else "attested"

    missing = [k for k in _REQUIRED_BRANCH_PROTECTION_FLAGS if protections.get(k) is not True]
    if missing:
        return EvalOutcome(
            status=ControlStatus.FAIL,
            reason=(
                f"Evidence file present but required protection(s) not enabled: {', '.join(sorted(missing))}. "
                f"Branch: {data.get('branch', 'unknown')}, attested: {data.get('attested_at', 'unknown')}."
            ),
            remediation="Enable the missing protections in GitHub Settings (Branches) and update the evidence file.",
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
            evidence_collection_method=ecm,
        )

    return EvalOutcome(
        status=ControlStatus.PASS,
        reason=(
            f"Branch protection evidence present and required protections {evidence_origin} as enabled. "
            f"Branch: {data.get('branch', 'unknown')}, attested: {data.get('attested_at', 'unknown')} "
            f"by {data.get('attested_by', 'unknown')}."
        ),
        remediation=(
            "Keep evidence file updated when GitHub settings change; re-attest after each configuration review."
        ),
        evidence_sources=[str(evidence.resolve())],
        confidence="high",
        evidence_collection_method=ecm,
    )


_SECRET_SCAN_TOKENS = (
    "gitleaks",
    "trufflehog",
    "detect-secrets",
    "git-secrets",
    "secretlint",
    "noseyparker",
    "gitguardian",
    "ggshield",
    "truffle security",
    "checkov",
    "ckv_secret",
)
_SECRET_SCAN_EXTRA_PATTERNS = (
    re.compile(r"trivy[^\n]{0,120}--scanners[^\n]{0,40}secret", re.I),
    re.compile(r"semgrep[^\n]{0,120}p/secrets", re.I),
    re.compile(r"checkov[^\n]{0,120}ckv_secret", re.I),
)
_GITIGNORE_SECRET_FRAGMENTS = (".env", "*.pem", "*.key", "secrets.", "credentials")
_PIN_REQ_PIN = re.compile(r"==\s*[0-9A-Za-z._-]+")


def _lockfile_has_content(path: Path) -> bool:
    """True when a lockfile actually locks something.

    ``is_file()`` was the whole test, so a zero-byte ``uv.lock`` -- what an interrupted
    ``uv lock`` or a ``touch`` leaves behind -- satisfied SEC-PINLOCK-052 and reported
    "Dependency lockfile or pinned requirements detected". An empty file pins nothing; the
    control exists to establish that versions are fixed, and an empty file establishes the
    opposite. Content is required, not just presence.
    """

    if not path.is_file():
        return False
    with contextlib.suppress(OSError):
        return bool(capped_repo_text(path).strip())
    return False


def _python_lock_or_pins(repo: Path) -> bool:
    if any(_lockfile_has_content(repo / n) for n in (_POETRY_LOCK, "Pipfile.lock", "uv.lock")):
        return True
    if any(_lockfile_has_content(repo / n) for n in ("requirements.lock", "requirements-lock.txt")):
        return True
    req = repo / _REQUIREMENTS_TXT
    if req.is_file():
        body = ""
        with contextlib.suppress(OSError):
            body = capped_repo_text(req)
        return bool(_PIN_REQ_PIN.search(body))
    return False


def _parse_evidence_date(value: str) -> date | None:
    s = value.strip()
    if len(s) >= 10:
        with contextlib.suppress(ValueError):
            return date.fromisoformat(s[:10])
    with contextlib.suppress(ValueError):
        return datetime.fromisoformat(s.replace("Z", "+00:00")).date()
    return None


def _digest_invalid_not_evaluated(evidence: Path) -> EvalOutcome:
    return EvalOutcome(
        status=ControlStatus.NOT_EVALUATED,
        reason=_INVALID_DIGEST_REASON,
        remediation=("Populate digest_sha256 with the real 64-character hex SHA-256 of the artifact/SBOM/attestation."),
        evidence_sources=[str(evidence.resolve())],
        confidence="low",
    )


def _digest_gate_outcome(evidence: Path, digests: Iterable[str]) -> EvalOutcome | None:
    """Refuse the first digest that is a template or is not a real SHA-256; ``None`` when all pass.

    The two refusals stay apart on purpose. A placeholder digest is a scaffold nobody filled in,
    so a human has to go and look (``manual-review-required``); a malformed one is evidence the
    kit cannot interpret at all, and claiming anything about it would be a guess
    (``not-evaluated``). Collapsing them would tell an adopter the same thing about two quite
    different problems.

    Four artifact-attestation controls -- SBOM and provenance, on AWS and on Azure -- ran
    identical copies of this loop. One copy is one place to keep the distinction correct.
    """

    for digest in digests:
        if is_placeholder_digest(digest):
            return _digest_placeholder_manual_review(evidence)
        if not _is_valid_sha256_digest(digest):
            return _digest_invalid_not_evaluated(evidence)
    return None


def _sbom_artifact_digest_strings(data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("artifact", "sbom"):
        block = data.get(key)
        if isinstance(block, dict):
            d = block.get("digest_sha256")
            if isinstance(d, str):
                out.append(d)
    return out


def _provenance_artifact_digest_strings(data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    art = data.get("artifact")
    if isinstance(art, dict):
        d = art.get("digest_sha256")
        if isinstance(d, str):
            out.append(d)
    att = data.get("attestation")
    if isinstance(att, dict):
        d2 = att.get("digest_sha256")
        if isinstance(d2, str):
            out.append(d2)
    return out


def _digest_placeholder_manual_review(evidence: Path) -> EvalOutcome:
    return EvalOutcome(
        status=ControlStatus.MANUAL_REVIEW_REQUIRED,
        reason=_DIGEST_PLACEHOLDER_REASON,
        remediation="Replace digest_sha256 values with hashes from your real release artifact and SBOM/provenance.",
        evidence_sources=[str(evidence.resolve())],
        confidence="low",
    )


def _azure_governance_evidence_dict(ctx: EvalContext) -> dict[str, Any] | None:
    evidence = ctx.repo_root / _KIT_DIR / "evidence" / "azure-pipeline-governance.json"
    if not evidence.is_file():
        return None
    data, error, _ph = _validate_json_evidence(
        evidence,
        schema_loader=_azure_pipeline_governance_schema,
        evidence_name="Azure pipeline governance",
    )
    if error or data is None:
        return None
    return data


_SCORECARD_MIN_SCORE = 5.0
# `FROM [--flag[=value] ...] <image> [AS <stage>]`, as Docker actually parses it.
#
# Dockerfile instruction keywords are case-insensitive and may be indented, and the previous
# pattern (`^FROM\s+(\S+)`, MULTILINE) accepted neither: `from alpine:3.19` and an indented
# `FROM alpine:3.19` are ordinary Dockerfiles that produced a PASS claiming every base image
# was digest-pinned. Its sibling in `evaluators_containers.py` already had both flags.
#
# The flag group is the other half. `FROM --platform=$BUILDPLATFORM alpine@sha256:...` is a
# pinned multi-arch build, and capturing the first token after FROM captured the flag, which
# has no `@sha256:` in it, so a correctly pinned Dockerfile was failed.
#
# Quantifiers are bounded because this pattern runs over target text (see
# `workflow_parser.py`). `\S` and `[ \t]` are disjoint, so the flag group cannot backtrack
# into itself. The capture stays `(\S+)` rather than the sibling's `([^\n]+)$`: this caller
# compares the ref against `scratch`, and `FROM scratch AS base` must match it.
_DOCKER_FROM_RE = re.compile(
    r"^[ \t]{0,200}FROM[ \t]{1,200}(?:--\S{1,200}[ \t]{1,200}){0,8}(\S{1,1000})",
    re.MULTILINE | re.IGNORECASE,
)

#: The same line, plus the optional ``AS <stage>`` that names it. Kept separate from
#: ``_DOCKER_FROM_RE`` because adding a group there would change what ``findall`` returns for
#: every existing caller. Bounded repetition throughout: this runs over target text.
_DOCKER_FROM_STAGE_RE = re.compile(
    r"^[ \t]{0,200}FROM[ \t]{1,200}(?:--\S{1,200}[ \t]{1,200}){0,8}(\S{1,1000})"
    r"(?:[ \t]{1,200}AS[ \t]{1,200}(\S{1,200}))?",
    re.MULTILINE | re.IGNORECASE,
)


class DockerFrom(NamedTuple):
    """One ``FROM`` line, with stage references resolved.

    ``ref`` is what was written. ``resolved`` is the registry image it ends up meaning, which
    differs only when ``ref`` names an earlier stage. ``names_a_stage`` says which case this
    is, so a control can ask the question it actually cares about.
    """

    ref: str
    resolved: str
    names_a_stage: bool


def docker_from_instructions(content: str) -> list[DockerFrom]:
    """Every ``FROM`` in *content*, in file order, with stage names resolved to real images.

    ``FROM base`` is not a pull. Docker resolves the name against the stages declared earlier
    in the same file and only falls through to a registry when nothing matches. Reading every
    ref as an image made ``CONT-IMAGE-001`` report a fully digest-pinned Dockerfile as
    unpinned::

        FROM python:3.12-slim@sha256:1234... AS base
        FROM base AS build
        FROM base AS runtime

        CONT-IMAGE-001  FAIL  without digest pin: Dockerfile: base; Dockerfile: base.

    Failing a repository that has already done what the control asks is not a conservative
    error. It is how a control gets waived, and a waived control is one nobody reads again.

    Resolution follows chains, because stages are routinely layered: a stage built ``FROM
    base`` and then used as ``FROM build`` resolves all the way back to the pinned image. It
    only ever looks BACKWARD, which is what Docker does -- a name used before it is declared
    matches no stage and really is a registry reference.

    Case-insensitive on stage names, matching Docker, which lowercases them.
    """

    out: list[DockerFrom] = []
    declared: dict[str, str] = {}
    for match in _DOCKER_FROM_STAGE_RE.finditer(content):
        ref = match.group(1)
        stage = match.group(2)
        target = declared.get(ref.lower())
        resolved = target if target is not None else ref
        out.append(DockerFrom(ref=ref, resolved=resolved, names_a_stage=target is not None))
        if stage:
            declared[stage.lower()] = resolved
    return out


def _find_dockerfiles(repo: Path) -> list[Path]:
    from oss_policy_kit.application.evaluators_common import find_dockerfiles

    return find_dockerfiles(repo)


def _find_dockerfiles_capped(repo: Path) -> tuple[list[Path], bool]:
    """As :func:`_find_dockerfiles`, plus whether the cap hid any file from the caller."""

    from oss_policy_kit.application.evaluators_common import find_dockerfiles_capped

    return find_dockerfiles_capped(repo)


_USER_RE = re.compile(r"^[^\S\n]*USER\s+(?!0\b)(?!root\b)(\S+)", re.MULTILINE | re.IGNORECASE)
_ROOT_USER_RE = re.compile(r"^[^\S\n]*USER\s+(root|0)[^\S\n]*$", re.MULTILINE | re.IGNORECASE)
_IMAGE_SCAN_TOKENS = (
    "trivy",
    "grype",
    "snyk",
    "anchore",
    "clair",
    "docker scout",
    "aquasecurity/trivy",
    "lacework",
    "sysdig",
)


def _org_mfa_schema() -> dict[str, Any]:
    return load_evidence_schema("evidence-org-mfa-posture.schema.json")


_SBOM_FORMAT_MARKERS: dict[str, tuple[str, ...]] = {
    "spdx": ("SPDXVersion:", "spdxVersion", "SPDX-"),
    "cyclonedx": ("CycloneDX", "cyclonedx", "bomFormat"),
}


def _detect_sbom_format(content: str) -> str | None:
    sample = content[:4000]
    for fmt, markers in _SBOM_FORMAT_MARKERS.items():
        if any(m in sample for m in markers):
            return fmt
    return None


def _detect_spdx_version(sample: str) -> tuple[str, str] | None:
    """Detect SPDX 3.x JSON-LD or SPDX 2.x JSON/tag-value; return ``("spdx", version)`` or None."""

    # SPDX 3.x JSON-LD
    if "spdx.dev/spec/3" in sample or '"@context"' in sample and "spdx" in sample.lower():
        m = re.search(r'"specVersion"\s*:\s*"(3\.\d+\.\d+)"', sample)
        if m:
            return ("spdx", m.group(1))
        if "spdx.dev/spec/3" in sample:
            return ("spdx", "3.0")
    # SPDX 2.x JSON
    m = re.search(r'"spdxVersion"\s*:\s*"SPDX-(\d+\.\d+)"', sample)
    if m:
        return ("spdx", m.group(1))
    # SPDX tag-value (2.x)
    m = re.search(r"SPDXVersion:\s*SPDX-(\d+\.\d+)", sample)
    if m:
        return ("spdx", m.group(1))
    return None


def _detect_sbom_format_and_version(content: str) -> tuple[str | None, str | None]:
    """Return ``(format, version)`` for an SBOM blob; either may be None.

    Recognises:

    - **CycloneDX** JSON via ``bomFormat`` and ``specVersion`` (1.0 ... 1.6+).
    - **SPDX 2.x** JSON via ``spdxVersion: SPDX-2.<minor>``.
    - **SPDX 2.x** tag-value via ``SPDXVersion: SPDX-2.<minor>``.
    - **SPDX 3.0+** JSON-LD via ``@context`` referencing the SPDX 3 spec, or
      ``creationInfo.specVersion: 3.<minor>.<patch>`` in an embedded
      element. The 3.x family changed shape significantly; the kit recognises
      v3 explicitly so BSI TR-03183-2 v2.1.0 validation can require it.
    """

    sample = content[:8000]
    # CycloneDX JSON
    if '"bomFormat"' in sample and ("CycloneDX" in sample or "cyclonedx" in sample.lower()):
        m = re.search(r'"specVersion"\s*:\s*"(\d+\.\d+)"', sample)
        return ("cyclonedx", m.group(1) if m else None)
    spdx = _detect_spdx_version(sample)
    if spdx is not None:
        return spdx
    return (_detect_sbom_format(content), None)


_BSI_HASH_PATTERN = re.compile(r'"(hashes|sha\d+|checksums?)"', re.IGNORECASE)
_BSI_PURL_PATTERN = re.compile(r'"(purl|packageURL)"', re.IGNORECASE)
_BSI_CPE_PATTERN = re.compile(r'"(cpe|cpe22Type|cpe23Type)"')
_BSI_LICENSE_PATTERN = re.compile(r'"(licenses?|licenseConcluded|licenseDeclared)"', re.IGNORECASE)
_BSI_SUPPLIER_PATTERN = re.compile(r'"(supplier|originator|publisher|author)"', re.IGNORECASE)
_BSI_VULN_PATTERN = re.compile(r'"vulnerabilities"\s*:\s*\[')


def _bsi_v2_1_in_scope(fmt: str | None, version: str | None) -> bool:
    """True when the SBOM format/version is in scope for BSI TR-03183-2 v2.1.0 (CycloneDX 1.6+, SPDX 3.0+)."""

    if fmt not in {"cyclonedx", "spdx"}:
        return False
    if fmt == "cyclonedx":
        if version is None:
            return False
        try:
            major, minor = version.split(".", 1)
            if int(major) < 1 or (int(major) == 1 and int(minor) < 6):
                return False
        except (ValueError, AttributeError):
            return False
    return not (fmt == "spdx" and (version is None or not version.startswith("3.")))


def _validate_bsi_tr_03183_v2_1(content: str, fmt: str | None, version: str | None) -> dict[str, bool] | None:
    """Validate an SBOM blob against BSI TR-03183-2 v2.1.0 required fields.

    Returns ``None`` when the SBOM format/version is not in scope (BSI v2.1.0
    targets CycloneDX 1.6+ and SPDX 3.0+; older versions are out of scope and
    receive no verdict). Returns a dict otherwise with the following keys:

    - ``identifiers_present`` (bool) — at least one of PURL or CPE detected.
    - ``hashes_present`` (bool) — cryptographic hash field detected.
    - ``licenses_present`` (bool) — license declaration detected.
    - ``supplier_present`` (bool) — supplier / originator / author detected.
    - ``vulnerability_data_separated`` (bool) — the SBOM does NOT embed a
      ``vulnerabilities[]`` array (BSI requires VEX separation).

    Heuristic: regex over the document text. The kit does not parse SPDX
    JSON-LD or CycloneDX schema fully — adopters needing strict conformance
    should pair this with a dedicated BSI conformance tool.
    """

    if not _bsi_v2_1_in_scope(fmt, version):
        return None

    return {
        "identifiers_present": bool(_BSI_PURL_PATTERN.search(content) or _BSI_CPE_PATTERN.search(content)),
        "hashes_present": bool(_BSI_HASH_PATTERN.search(content)),
        "licenses_present": bool(_BSI_LICENSE_PATTERN.search(content)),
        "supplier_present": bool(_BSI_SUPPLIER_PATTERN.search(content)),
        "vulnerability_data_separated": not bool(_BSI_VULN_PATTERN.search(content)),
    }


def _find_sbom_files(repo: Path) -> list[Path]:
    candidates: list[Path] = []
    for pat in ("*.spdx", "*.spdx.json", "*.cdx.json", "sbom.json", "sbom.xml", "bom.json", "bom.xml"):
        for p in sorted(repo.rglob(pat)):
            if p.is_file():
                candidates.append(p)
    return candidates[:10]


_AUDIT_STREAM_SIGNAL_PATHS: tuple[str, ...] = (
    ".github/audit-log-streaming.yml",
    ".github/audit-log-streaming.yaml",
    "RELEASE_OPERATIONS.md",
    "docs/release-readiness.md",
)
_AUDIT_STREAM_SIGNAL_KEYWORDS: tuple[str, ...] = (
    "audit_log_streaming",
    "audit-log-streaming",
    "audit log streaming",
)


def _audit_stream_signal_match(repo: Path) -> Path | None:
    """Return a clone-visible path that signals audit log streaming, or None."""

    for rel in _AUDIT_STREAM_SIGNAL_PATHS:
        p = repo / rel
        if not _has_content(p):
            # `touch .github/audit-log-streaming.yml` used to satisfy three controls. A
            # configuration file implies intent, and a file holding nothing implies none.
            continue
        # Configuration YAMLs imply intent on their own; doc files require a keyword match
        # so a generic release-readiness.md without an audit-streaming section does not pass.
        if rel.endswith((".yml", ".yaml")):
            return p
        try:
            text = capped_repo_text(p).lower()
        except OSError:
            continue
        if any(kw in text for kw in _AUDIT_STREAM_SIGNAL_KEYWORDS):
            return p
    return None


_DISCLOSURE_SLA_KEYWORDS: tuple[str, ...] = (
    "respond within",
    "acknowledge within",
    "acknowledgement within",
    "response within",
    "we will respond",
    "we aim to respond",
    "response time",
    "response sla",
    "triage within",
    "initial response",
)


def _disclosure_sla_signal_match(repo: Path) -> tuple[Path, str] | None:
    """Return (path, matched_keyword) if SECURITY.md mentions a response SLA, else None.

    Heuristic only — looking for any of the phrases in :data:`_DISCLOSURE_SLA_KEYWORDS`
    in ``SECURITY.md`` or ``.github/SECURITY.md``. The intent is "did the maintainer
    write down *any* SLA-shaped commitment", not "is the SLA fast enough". The latter
    judgement belongs to the operator / auditor.
    """

    for rel in (_SECURITY_MD, ".github/SECURITY.md", "docs/SECURITY.md"):
        p = repo / rel
        if not p.is_file():
            continue
        try:
            text = capped_repo_text(p).lower()
        except OSError:
            continue
        for kw in _DISCLOSURE_SLA_KEYWORDS:
            if kw in text:
                return (p, kw)
    return None


_PROV_VERIFY_FILES: tuple[tuple[str, Callable[[], dict[str, Any]]], ...] = (
    ("github-provenance-artifact.json", _github_provenance_artifact_schema),
    ("azure-provenance-artifact.json", _azure_provenance_artifact_schema),
    ("aws-provenance-artifact.json", _aws_provenance_artifact_schema),
)


def _prov_verify_lookup_order(profile_id: str) -> tuple[tuple[str, Callable[[], dict[str, Any]]], ...]:
    """Order provenance evidence files to prefer the family that matches *profile_id*."""

    pid = profile_id.lower()
    if pid.startswith("github-"):
        return _PROV_VERIFY_FILES
    if pid.startswith("azure-"):
        return tuple(sorted(_PROV_VERIFY_FILES, key=lambda x: 0 if "azure" in x[0] else 1))
    if pid.startswith("aws-"):
        return tuple(sorted(_PROV_VERIFY_FILES, key=lambda x: 0 if "aws" in x[0] else 1))
    return _PROV_VERIFY_FILES


def _verification_freshness_status(verified_at: str, *, max_age_days: int) -> str:
    try:
        dt = datetime.fromisoformat(verified_at.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return "unparseable"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    now = utc_now()
    age = (now - dt).days
    if age < 0:
        return "future"
    if age <= max_age_days:
        return "fresh"
    return "stale"


_SELF_HOSTED_PATTERN = re.compile(r"runs-on\s*:\s*(.+)", re.IGNORECASE)


class RepoText(NamedTuple):
    """The text of a file the AUDITED repository controls, and whether it was really read.

    Every control that scans a repository file needs the same three things and most of them
    open-coded two: the bytes, a ceiling, and a decode that honours the encoding the file
    declares. What none of them had was the fourth: a way to tell "I read it and the signal is
    not there" apart from "I never read it". Those are different claims, and reporting the first
    for the second is how a control states an absence about a file nobody opened.
    """

    #: The decoded text, or ``""`` when nothing legible came back.
    text: str
    #: Nothing usable was read. A control concluding from absence must withdraw, per ADR-045.
    unread: bool
    #: Operator-facing reason, for the withdrawal message. ``""`` when the file was read.
    why: str


def read_repo_text(path: Path, *, max_bytes: int = MAX_CI_CONFIG_BYTES, label: str = "File") -> RepoText:
    """Read a repository-controlled file the way a control is allowed to read one.

    Three refusals, each of which used to be an unbounded or silent read somewhere:

    * **over the ceiling** -- the audited repository decides this file's size, and before the
      cap existed it also decided how long the audit ran. ``oversize_reason`` is checked before
      the bytes are touched, because a cap applied after the read has already paid for it.
    * **unreadable bytes** -- a permission error, a directory where a file was expected, a
      broken link. ``bad_input_detail`` rather than ``str(exc)``, which appends the resolved
      filename and would publish the host layout into a report (M-002).
    * **an encoding this reader cannot honour** -- see ``DecodedSource.wide_unhonoured``. The
      text would be mojibake, and mojibake is indistinguishable from an absent signal.

    Anything else is read, including a file whose bytes lost a character to the replacement
    decode: that is a lossy read of a legible file, the structure around the loss survives, and
    a control is still entitled to its verdict.
    """

    oversize = oversize_reason(path, max_bytes, label=label)
    if oversize is not None:
        return RepoText("", True, oversize)
    try:
        data = path.read_bytes()
    except OSError as exc:
        return RepoText("", True, bad_input_detail(exc))
    read = decode_source_detail(data)
    if read.wide_unhonoured:
        return RepoText("", True, f"{label} declares a wide encoding this reader could not decode: {path.name}")
    return RepoText(read.text, False, "")


def capped_repo_bytes(path: Path, *, max_bytes: int = MAX_CI_CONFIG_BYTES, label: str = "File") -> bytes:
    """The bytes of a repository-controlled file, refused past *max_bytes*.

    The bytes counterpart of :func:`capped_repo_text`, for readers that decode themselves --
    ``ast.parse`` honouring a PEP 263 line, ``decode_source`` honouring a BOM. Same contract:
    **OSError still propagates**, and only the ceiling is added. An over-cap file reads as empty,
    which is the answer these readers already give for a file with nothing usable in it.
    """

    if oversize_reason(path, max_bytes, label=label) is not None:
        return b""
    return path.read_bytes()


def capped_repo_text(path: Path, *, max_bytes: int = MAX_CI_CONFIG_BYTES, label: str = "File") -> str:
    """The text of a repository-controlled file, refused past *max_bytes*.

    The narrow sibling of :func:`read_repo_text`, for the reads that already existed. It keeps
    ``read_text``'s contract exactly -- **OSError still propagates** -- and adds only the ceiling.
    That distinction is not cosmetic: several controls here tell "unreadable" apart from "empty"
    by catching the exception, and a helper that swallows it silently converts a withdrawal back
    into the false absence this project keeps fixing. Retrofitting ``read_repo_text`` over those
    call sites broke twenty tests that were, correctly, asserting exactly that.

    Why the ceiling matters at all: the audited repository writes these files, and in CI against
    a fork an attacker writes them. Before the cap, that repository decided how long its own
    audit ran. ``MAX_CI_CONFIG_BYTES`` is 1 MiB, generous for any README, SECURITY.md, workflow
    or Dockerfile, and an over-cap file reads as empty rather than as an error -- the same answer
    the scanners have always given for a file with nothing usable in it.

    ``decode_source`` rather than a bare UTF-8 read, so a file in the encoding it declares is
    honoured. That is additive: every input reads at least as well as it did before.
    """

    if oversize_reason(path, max_bytes, label=label) is not None:
        return ""
    return decode_source(path.read_bytes())


def _workflow_text(path: Path) -> str:
    """The workflow's text, or ``""`` when nothing legible came back.

    Routed through ``decode_source`` rather than a bare UTF-8 read for the reason that primitive
    exists: YAML 1.2 requires UTF-16 and UTF-32 support, so a workflow saved that way is a
    workflow, and reading it as UTF-8 produced mojibake in which no ``runs-on:`` exists. Measured
    before this change, on a push-triggered workflow declaring ``runs-on: [self-hosted, linux]``
    written UTF-16: GH-RUNNER-062 moved from manual-review-required to PASS, "No self-hosted
    runners detected in workflows".

    ``""`` for a wide file this reader cannot honour, which is the same answer an unreadable file
    already gave. The emptiness is not the whole fix -- a caller that concludes an absence from
    it is still wrong -- so ``_self_hosted_workflow_paths`` reports those paths separately.
    """

    try:
        read = decode_source_detail(capped_repo_bytes(path, label="Workflow"))
    except OSError:
        return ""
    return "" if read.wide_unhonoured else read.text


def _classify_self_hosted_runner(text: str) -> tuple[bool, bool]:
    """Return ``(is_self_hosted, is_ephemeral)`` from workflow text via the runner pattern.

    Comments are blanked first: GH-RUNNER-062 moved a repository off PASS because a
    ``# runs-on: self-hosted`` line someone had commented out looked like a self-hosted
    runner to it. Which runner a job uses is decided by the line that runs, not the one
    beside it.
    """

    text = strip_yaml_comments(text)
    is_self = False
    is_ephemeral = False
    for match in _SELF_HOSTED_PATTERN.finditer(text):
        line = match.group(1).strip().lower()
        if "self-hosted" in line:
            is_self = True
            if "ephemeral" in line:
                is_ephemeral = True
    return is_self, is_ephemeral


def _self_hosted_workflow_paths(repo: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Return (all_self_hosted, marked_ephemeral, unread) by raw scanning workflow YAMLs.

    The third list is the point of the signature. An empty ``all_self_hosted`` used to mean two
    different things -- every workflow was read and none uses a self-hosted runner, or some
    workflow was never legible -- and the control downstream reported the first for both.
    """

    wf_dir = repo / _GITHUB_DIR / "workflows"
    if not wf_dir.is_dir():
        return [], [], []
    all_self: list[Path] = []
    ephemeral_self: list[Path] = []
    unread: list[Path] = []
    for yml in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
        # ``read_repo_text`` rather than the capped reader: this loop has to tell "the file was
        # refused" apart from "the file is empty", and only the reporting reader carries that.
        # A file over the ceiling decodes to "" through the capped reader and would otherwise be
        # counted as a workflow that declares no runner, which is the absence claim this whole
        # function exists to stop making.
        candidate = read_repo_text(yml, label="Workflow")
        if candidate.unread:
            unread.append(yml)
            continue
        text = candidate.text
        if not text:
            # A genuinely empty workflow declares no runner. That is a real absence, not a gap.
            continue
        is_self, is_ephemeral = _classify_self_hosted_runner(text)
        if is_self:
            all_self.append(yml)
            if is_ephemeral:
                ephemeral_self.append(yml)
    return all_self, ephemeral_self, unread


_RELEASE_ARCHIVE_SIGNAL_PATHS: tuple[str, ...] = (
    "RELEASE_ARCHIVAL.md",
    ".github/release-archival.yml",
    ".github/release-archival.yaml",
    "docs/release-readiness.md",
    "docs/release-archival.md",
)
_RELEASE_ARCHIVE_KEYWORDS: tuple[str, ...] = (
    "release archival",
    "release_archival",
    "release-archival",
    "retention policy",
    "retention_years",
)


def _release_archive_signal_match(repo: Path) -> Path | None:
    for rel in _RELEASE_ARCHIVE_SIGNAL_PATHS:
        p = repo / rel
        if not _has_content(p):
            continue
        if rel.endswith((".yml", ".yaml")):
            return p
        try:
            text = capped_repo_text(p).lower()
        except OSError:
            continue
        if any(kw in text for kw in _RELEASE_ARCHIVE_KEYWORDS):
            return p
    return None


_SAST_SEMGREP_EVIDENCE_FILENAME = "sast-semgrep.json"
_SAST_SEMGREP_SCHEMA_PREFIX = "oss-policy-kit/evidence/sast-semgrep/"
# Re-exported from the module that owns defensive reading, so SARIF and every other
# user-controlled document are measured by one scanner against one budget. Two copies
# of a depth guard is two things to keep in step, and the SARIF copy was the only one
# any loader actually consulted.
_MAX_SARIF_JSON_DEPTH = MAX_JSON_DEPTH
_advance_json_string = _advance_json_string_impl
_max_json_nesting_depth = max_json_nesting_depth


def _load_sarif_runs(sarif_path: Path) -> tuple[list[Any] | None, str | None]:
    """Read + validate a SARIF file, returning ``(runs_list, None)`` or ``(None, error)``.

    Every error string here becomes an evaluator ``reason``, so none of them may embed the
    exception object: ``str(OSError)`` carries the filename it was handed (M-002).
    ``bad_input_detail`` is the one place allowed to decide how a bad file is described.
    """

    oversize = oversize_reason(sarif_path, MAX_SARIF_BYTES, label="SARIF")
    if oversize is not None:
        return None, oversize
    try:
        raw = sarif_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return None, f"Could not read SARIF file: {bad_input_detail(exc)}."
    except UnicodeDecodeError as exc:
        return None, f"Could not decode SARIF file as UTF-8: {bad_input_detail(exc)}."
    if _max_json_nesting_depth(raw) > _MAX_SARIF_JSON_DEPTH:
        return None, "Could not parse SARIF JSON: document is too deeply nested."
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        return None, f"Could not parse SARIF JSON: {bad_input_detail(exc)}."
    except RecursionError:
        return None, "Could not parse SARIF JSON: document is too deeply nested."
    # This condition used to be one expression, and it could not protect the test it guarded:
    # when *doc* was not a mapping, `not isinstance(...)` short-circuited the `or` and thereby
    # FORCED `"runs" not in doc` to run against the very non-mapping it had just detected --
    # TypeError for a number or null, and for a string a silent substring test that fell
    # through to `.get`. A non-string `$schema` raised on `.endswith` before the `and` was
    # reached at all. Every one of those is exit 3 with no report, from files that third-party
    # tools and adopter `jq` glue produce: `jq -s '.[0]' *.sarif` over an empty glob writes
    # literally `null`. Four controls read this, across eight shipped profiles, and
    # `evaluate-many` aborted the whole fleet on the first bad file.
    if not isinstance(doc, dict):
        return None, f"SARIF file root must be a JSON object, not a {type(doc).__name__}."
    schema = doc.get("$schema")
    declares_sarif_schema = isinstance(schema, str) and schema.endswith("sarif-schema-2.1.0.json")
    if not declares_sarif_schema and "runs" not in doc:
        # Accept SARIF docs without an explicit $schema; just require the runs[] array.
        return None, "SARIF file missing top-level 'runs' array."
    runs = doc.get("runs") or []
    if not isinstance(runs, list):
        return None, "SARIF 'runs' is not an array."
    return runs, None


def _sarif_rule_levels(run: dict[str, Any]) -> dict[str, str]:
    """Map ``ruleId -> defaultConfiguration.level`` for one SARIF run."""

    rule_levels: dict[str, str] = {}
    # `(x or {}).get(...)` reads like a null-safe walk and is not one: `or` substitutes only
    # for a FALSY value, so `tool: "semgrep"` -- a truthy string -- reached `.get` and raised.
    rules = as_mapping(as_mapping(as_mapping(run).get("tool")).get("driver")).get("rules") or []
    if not isinstance(rules, list):
        return rule_levels
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rid = rule.get("id")
        if not isinstance(rid, str):
            continue
        default_level = as_mapping(rule.get("defaultConfiguration")).get("level")
        if isinstance(default_level, str):
            rule_levels[rid] = default_level
    return rule_levels


def _sarif_rule_scores(run: dict[str, Any]) -> dict[str, Any]:
    """Map ``ruleId -> security-severity`` for one SARIF run: a CVSS score, as the scanner wrote it."""

    rules = as_mapping(as_mapping(run.get("tool")).get("driver")).get("rules")
    return {
        str(rule.get("id")): as_mapping(rule.get("properties")).get("security-severity")
        for rule in (rules if isinstance(rules, list) else [])
        if isinstance(rule, dict)
    }


def _count_sarif_run(run: dict[str, Any], rule_levels: dict[str, str], counts: dict[str, int]) -> None:
    """Tally one run's result levels into ``counts`` (in place)."""

    results = run.get("results") or []
    if not isinstance(results, list):
        return
    for result in results:
        if not isinstance(result, dict):
            continue
        level = result.get("level")
        if not isinstance(level, str):
            rid = result.get("ruleId")
            level = rule_levels.get(rid, "warning") if isinstance(rid, str) else "warning"
        level = level.lower()
        if level not in counts:
            level = "warning"
        counts[level] += 1


def _sarif_runs_hold_results(runs: list[Any]) -> bool:
    """True when every run says what its scan found.

    A run with no ``results`` did not report what it found, which is not the same as finding
    nothing. ``null`` is a clean scan: gitleaks 8.0 and 8.2 write it where 8.10 and later write ``[]``.
    """

    results = [as_mapping(run).get("results", "absent") for run in runs]
    return bool(runs) and all(
        found is None or (isinstance(found, list) and all(isinstance(result, dict) for result in found))
        for found in results
    )


def _parse_sarif_findings(
    sarif_path: Path,
) -> tuple[dict[str, int] | None, str | None]:
    """Return ({"error": int, "warning": int, "note": int, "none": int}, None)
    on success, or (None, error_message) on parse failure.

    A file that parses but does not hold the results of every run returns both: the
    findings that could be counted still block, and the message says why a count of
    zero is not a clean scan.

    SARIF 2.1.0 result-level levels are: error, warning, note, none. When a
    result omits ``level``, the rule's ``defaultConfiguration.level`` applies
    (per the SARIF spec). Missing both is treated as ``warning`` per the spec.
    """

    runs, err = _load_sarif_runs(sarif_path)
    if err is not None or runs is None:
        return None, err
    counts: dict[str, int] = {"error": 0, "warning": 0, "note": 0, "none": 0}
    for run in runs:
        if isinstance(run, dict):
            _count_sarif_run(run, _sarif_rule_levels(run), counts)
    if not _sarif_runs_hold_results(runs):
        return counts, "SARIF has no scan results, or has a run without them, so a clean scan cannot be confirmed."
    return counts, None


def _eval_sarif_adapter(
    ctx: EvalContext,
    *,
    tool_name: str,
    evidence_relpath: str,
    scan_command_hint: str,
    fail_on_error: bool = True,
    fail_on_warning: bool = False,
) -> EvalOutcome:
    """Generic SARIF-ingest evaluator shared by zizmor / poutine / OSV / Gitleaks.

    Returns:

    - ``manual-review-required`` if the evidence file is missing.
    - ``manual-review-required`` if SARIF parsing fails, or if nothing blocks and
      the file does not hold the results of every run.
    - ``fail`` if ``fail_on_error`` and there is at least one ``error``-level
      finding (or any finding when ``fail_on_warning=True``).
    - ``pass`` otherwise, surfacing the counts in ``reason``.
    """

    evidence = ctx.repo_root / evidence_relpath
    if not evidence.is_file():
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=(
                f"No {tool_name} SARIF evidence at {evidence_relpath}. Findings cannot be verified from a clone alone."
            ),
            remediation=(f"{scan_command_hint} and drop the resulting SARIF at {evidence_relpath}."),
            evidence_sources=[],
            confidence="medium",
        )
    counts, err = _parse_sarif_findings(evidence)
    if counts is None:
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=err or f"{tool_name} SARIF parse failed.",
            remediation=f"Regenerate the {tool_name} SARIF and re-attach to {evidence_relpath}.",
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )
    total = sum(counts.values())
    if fail_on_warning and total > 0:
        return EvalOutcome(
            status=ControlStatus.FAIL,
            reason=(
                f"{tool_name} reported {total} finding(s): "
                f"error={counts['error']}, warning={counts['warning']}, "
                f"note={counts['note']}, none={counts['none']}."
            ),
            remediation=f"Address {tool_name} findings or document waivers under waivers/.",
            evidence_sources=[str(evidence.resolve())],
            confidence="high",
            evidence_collection_method=EvidenceCollectionMethod.MANUAL,
        )
    if fail_on_error and counts["error"] > 0:
        return EvalOutcome(
            status=ControlStatus.FAIL,
            reason=(
                f"{tool_name} reported {counts['error']} error-level finding(s) "
                f"(warning={counts['warning']}, note={counts['note']})."
            ),
            remediation=f"Address {tool_name} error-level findings or document waivers under waivers/.",
            evidence_sources=[str(evidence.resolve())],
            confidence="high",
            evidence_collection_method=EvidenceCollectionMethod.MANUAL,
        )
    if err is not None:
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=f"{tool_name} {err}",
            remediation=f"Re-run a current version of {tool_name} and re-attach its SARIF to {evidence_relpath}.",
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )
    return EvalOutcome(
        status=ControlStatus.PASS,
        reason=(
            f"{tool_name} SARIF parsed cleanly: error={counts['error']}, "
            f"warning={counts['warning']}, note={counts['note']}, none={counts['none']}."
        ),
        remediation=f"Re-scan with {tool_name} at least once per release.",
        evidence_sources=[str(evidence.resolve())],
        confidence="high",
        evidence_collection_method=EvidenceCollectionMethod.MANUAL,
    )


_ZIZMOR_SEVERITY_KEYS: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
    "unknown",
)


def _iter_sarif_results(doc: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield each ``result`` dict across all runs of a SARIF document."""

    runs = doc.get("runs") or []
    if not isinstance(runs, list):
        return
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results") or []
        if not isinstance(results, list):
            continue
        for result in results:
            if isinstance(result, dict):
                yield result


def _parse_zizmor_severity_properties(
    sarif_path: Path,
) -> tuple[dict[str, int] | None, str | None]:
    """Return zizmor-specific severity counts from ``result.properties``.

    zizmor surfaces its own severity vocabulary via
    ``result.properties.security_severity_level`` (one of ``Critical``, ``High``,
    ``Medium``, ``Low``, ``Informational``, ``Unknown``). The standard SARIF
    ``level`` (error/warning/note/none) read by ``_parse_sarif_findings`` remains
    the source of truth for the gate decision; this helper produces supplementary
    counts surfaced in the evaluator reason so operators can see the upstream-tool
    severity vocabulary alongside the SARIF level.

    Returns ``(counts, None)`` on success — ``counts`` is a dict keyed by
    lowercased severity name with all six keys present (zero where absent).
    Returns ``(None, message)`` on parse failure.
    """
    oversize = oversize_reason(sarif_path, MAX_SARIF_BYTES, label="SARIF")
    if oversize is not None:
        return None, oversize
    try:
        raw = sarif_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return None, f"Could not read SARIF file: {bad_input_detail(exc)}."
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"Could not parse SARIF JSON: {bad_input_detail(exc)}."
    if not isinstance(doc, dict):
        return None, "SARIF file is not a JSON object."
    runs = doc.get("runs") or []
    if not isinstance(runs, list):
        return None, "SARIF 'runs' is not an array."
    counts: dict[str, int] = dict.fromkeys(_ZIZMOR_SEVERITY_KEYS, 0)
    for result in _iter_sarif_results(doc):
        props = result.get("properties") or {}
        if not isinstance(props, dict):
            continue
        sev = props.get("security_severity_level")
        if not isinstance(sev, str):
            continue
        key = sev.strip().lower()
        if key not in counts:
            key = "unknown"
        counts[key] += 1
    return counts, None


def _scan_gitlab_pipelines(ctx: EvalContext, hints: tuple[str, ...]) -> list[Path]:
    """Return GitLab pipeline files whose text contains any of ``hints`` (case-insensitive).

    Comments are blanked first. GL-PIPE-012 granted a PASS -- "pipeline(s) document artifact
    retention / signing posture" -- for a pipeline whose only mention of `cosign` was a note
    saying it had not been set up yet. GL-PIPE-009 reads through the same scanner.
    """

    matched: list[Path] = []
    for p in ctx.gitlab_ci.pipeline_paths:
        with contextlib.suppress(OSError):
            text = strip_yaml_comments(capped_repo_text(p)).lower()
            if any(h in text for h in hints):
                matched.append(p)
    return matched


def _gl_no_pipeline_response(control_id: str, remediation: str) -> EvalOutcome:
    return EvalOutcome(
        status=ControlStatus.NOT_APPLICABLE,
        reason=f"No GitLab CI pipelines to evaluate; {control_id} is not applicable.",
        remediation=remediation,
        evidence_sources=[],
        confidence="high",
    )


_HARDEN_RUNNER_PATTERNS: tuple[str, ...] = (
    "step-security/harden-runner",
    "stepsecurity/harden-runner",
)
_LLM_SDK_HINTS: tuple[str, ...] = (
    "transformers",
    "openai",
    "anthropic",
    "langchain",
    "llama-index",
    "llamaindex",
    "huggingface",
    "huggingface_hub",
    "mistralai",
    "cohere",
)
_AI_SECURITY_HEADINGS: tuple[str, ...] = (
    "ai security considerations",
    "ai/llm security",
    "llm security considerations",
    "model security",
    "generative ai security",
)


def _strip_html_comments(text: str) -> str:
    """Remove closed HTML comments, in one left-to-right pass.

    This was ``re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)``. A non-greedy scan that never
    finds its terminator restarts at the next ``<!--`` and runs to end-of-file again, so a
    document that opens comments without closing them costs O(comments x length). An adopter's
    ``SECURITY.md`` is attacker-controlled input to a CI gate: 128 KiB of unclosed ``<!--`` took
    `evaluate` from 0.98s to 45.72s under `cra-eu-ai-act-art11-1`, and the cost is quadratic from
    there.

    The semantics are the regex's, deliberately unchanged. An UNTERMINATED ``<!--`` is ordinary
    text, not a comment running to the end -- that is how the previous release read it, and
    reading less is what this codebase is not allowed to do. A second opener inside a comment is
    consumed with it, because the first ``-->`` closes both, exactly as a non-greedy match did.
    """

    out: list[str] = []
    pos = 0
    while (start := text.find("<!--", pos)) >= 0:
        end = text.find("-->", start + 4)
        if end < 0:
            break
        out.append(text[pos:start])
        pos = end + 3
    out.append(text[pos:])
    return "".join(out)


#: The title group is greedy and untrimmed on purpose: the previous `\s+(.*?)\s*$` made the
#: lazy title and the trailing whitespace compete for the same spaces, which is quadratic in
#: the length of the line -- and the line comes from the target's own README. Trimming
#: happens where the title is consumed.
#: `\S` opens the title so the whitespace run before it and the title cannot trade
#: characters; an all-whitespace title leaves the group unmatched, which the consumer
#: reads as an empty heading, the same answer as before.
_ATX_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(\S.*)?$")
_SETEXT_UNDERLINE_RE = re.compile(r"^\s{0,3}(?:=+|-{2,})\s*$")
_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")


def _markdown_sections(text: str) -> list[tuple[str, str]]:
    """``(heading, body)`` for every Markdown section, heading lowercased.

    Three controls used to decide a section was documented by lowercasing the file and testing
    whether the phrase appeared anywhere in it, so a heading someone commented out, a heading with
    nothing under it, and the bare word "limitations" in a sentence all earned the same
    conformance PASS as a published section.

    Reading structure is what separates them. HTML comments come out first -- a commented-out
    heading is a draft. Fenced code is skipped, because a template showing people what to write is
    not the thing written. ATX (``## Title``, closing hashes optional) and setext (underlined)
    headings both count.

    A section's body runs to the next heading of the SAME OR SHALLOWER level, so a subsection is
    part of its parent. Ending it at the next heading of any level made the parent of a nested
    document empty, and "empty" is what disqualifies a section -- so three conformance controls
    withdrew a true PASS from a SECURITY.md that publishes the section and organises it under
    sub-headings, which is how anyone writes more than a paragraph. The counterpart still holds:
    an outline whose subsections are also empty stays empty.

    A heading with an empty body is returned with that empty body rather than dropped: callers
    decide whether emptiness disqualifies it, which lets one parser answer both "is there a
    heading" and "does it say anything".
    """

    # A UTF-8 BOM is not part of the first heading. The raw-text read this replaced was immune to
    # it -- `"## title" in text` does not care what precedes the match -- so leaving it in would
    # lose three conformance sections on any SECURITY.md an editor saved with a signature.
    lines = _strip_html_comments(text.lstrip("﻿")).splitlines()
    kept: list[str] = []
    #: (level, index into ``kept`` where this heading's body starts, title)
    heads: list[tuple[int, int, str]] = []
    fenced = False
    index = 0
    while index < len(lines):
        line = lines[index]
        if _FENCE_RE.match(line):
            fenced = not fenced
            index += 1
            continue
        if fenced:
            index += 1
            continue
        atx = _ATX_HEADING_RE.match(line)
        setext = (
            not atx
            and line.strip()
            and index + 1 < len(lines)
            and _SETEXT_UNDERLINE_RE.match(lines[index + 1])
            and not _ATX_HEADING_RE.match(lines[index + 1])
        )
        if atx:
            title = (atx.group(2) or "").strip().rstrip("#").strip().lower()
            heads.append((len(atx.group(1)), len(kept), title))
            index += 1
            continue
        if setext:
            heads.append((1 if lines[index + 1].lstrip().startswith("=") else 2, len(kept), line.strip().lower()))
            index += 2
            continue
        kept.append(line)
        index += 1

    # Where each section ends: the start of the next heading at the same or a shallower level.
    # A monotonic stack answers all of them in one pass.
    #
    # The first version searched forward with `heads[position + 1:]`, which copies the tail of the
    # list for every heading -- O(headings^2), and it re-created inside this very function the
    # denial of service `_strip_html_comments` above had just removed from it: a 1 MiB SECURITY.md
    # of headings went from 0.049s to 14.255s. Deleting only the slice would not be enough either,
    # because the forward scan itself stays quadratic on a document of deeply nested headings. The
    # stack is linear on every shape.
    ends = [len(kept)] * len(heads)
    open_headings: list[int] = []
    for position, (level, start, _title) in enumerate(heads):
        while open_headings and heads[open_headings[-1]][0] >= level:
            ends[open_headings.pop()] = start
        open_headings.append(position)
    return [(title, "\n".join(kept[start : ends[position]])) for position, (_level, start, title) in enumerate(heads)]


def _documents_section(path: Path, headings: tuple[str, ...]) -> bool:
    """True when ``path`` carries one of ``headings`` as a real heading with something under it."""

    with contextlib.suppress(OSError):
        text = capped_repo_text(path)
        return any(any(hint in title for hint in headings) and body.strip() for title, body in _markdown_sections(text))
    return False


#: The four documents a section can be published in, in the order they are consulted.
_SECTION_DOCUMENTS: tuple[str, ...] = (_SECURITY_MD, _README_MD, ".github/SECURITY.md", "docs/SECURITY.md")


def _scan_readme_for_section(repo: Path, hints: tuple[str, ...]) -> Path | None:
    """The document whose TEXT carries one of ``hints``.

    Used by the CRA controls, whose hints are phrases that belong in prose: `## Configuration`
    followed by "we ship a secure default posture" really does document secure defaults, and
    demanding the phrase in a heading would lose it.
    """

    for rel in _SECTION_DOCUMENTS:
        p = repo / rel
        if not p.is_file():
            continue
        with contextlib.suppress(OSError):
            text = capped_repo_text(p).lower()
            if any(h in text for h in hints):
                return p
    return None


def _scan_readme_for_heading(repo: Path, headings: tuple[str, ...]) -> Path | None:
    """The document that PUBLISHES one of ``headings`` as a section with a body.

    Used by the controls whose hints are section titles. A heading someone commented out, one
    with nothing under it, one inside a fenced template, and the words appearing in a sentence
    are all rejected here -- each of them used to earn the same conformance PASS as a published
    section.
    """

    for rel in _SECTION_DOCUMENTS:
        p = repo / rel
        if p.is_file() and _documents_section(p, headings):
            return p
    return None


_DIGEST_SHAPE_RE = re.compile(r"^[0-9a-f]{32,}$", re.IGNORECASE)

#: Values that name a gap rather than a version. `has_placeholder_values` does not cover these,
#: and `is_placeholder_digest` cannot be used for `model_sha` at all: it rejects `"a" * 64`, which
#: this control has to accept as a digest -- the question here is shape, not entropy.
_VERSION_PLACEHOLDERS: frozenset[str] = frozenset({"tbd", "todo", "fixme", "x", "n/a", "na", "none", "unknown", "?"})


def _is_digest_shaped(value: object) -> bool:
    """True when ``value`` has the shape of a content digest rather than a stand-in for one."""

    return isinstance(value, str) and bool(_DIGEST_SHAPE_RE.match(value.strip()))


def _is_real_version(value: object) -> bool:
    """True when ``value`` names a version rather than admitting there is not one yet."""

    return isinstance(value, str) and bool(value.strip()) and value.strip().lower() not in _VERSION_PLACEHOLDERS


def _parts_within_repo(path: Path, repo_root: Path) -> tuple[str, ...]:
    """``path``'s parts relative to the repository, or its own parts when it lies outside.

    A skip-list names directories INSIDE the repository -- vendored code, caches, version control.
    Tested against the absolute path it also matches an ANCESTOR the adopter happened to name
    `.venv` or `node_modules`, and then the repository's own files are skipped because of where it
    was cloned. `PATH-02` was the severe form of this in the Terraform walker, where twelve
    controls went on to assert positively that no Terraform existed.

    A path outside the repository keeps its absolute parts on purpose: for the vendoring checks
    that is the honest answer, since a file under someone else's `site-packages` is not the
    adopter's work regardless of where the repository sits.
    """

    with contextlib.suppress(ValueError):
        return path.resolve().relative_to(repo_root.resolve()).parts
    return path.parts


def _is_vendored(path: Path, repo_root: Path) -> bool:
    """True when ``path`` sits in a dependency tree rather than in the adopter's own source.

    A file named ``test_adversarial.py`` inside ``site-packages`` is somebody else's test, and
    crediting it answers a question about this repository with evidence from another one.
    """

    return any(
        part == "site-packages" or part.startswith(".venv") or part in _AI_AGENT_SKIP_DIRS
        for part in _parts_within_repo(path, repo_root)
    )


def _llm_sdk_scan(repo: Path) -> tuple[Path | None, bool]:
    """``(manifest declaring an SDK, every manifest present was readable)``.

    The second value is what separates "this repository declares no LLM SDK" from "the kit could
    not tell". `not-applicable` is a claim about the repository and no summary counts it, which
    makes it the quietest place for a false statement -- so it is only available once at least one
    manifest existed and every one of them parsed.
    """

    # An AND across the manifests, not an OR. The flag used to be set by any file that could be
    # read, so one readable `pyproject.toml` spoke for a malformed `package.json` beside it and the
    # control announced that every manifest had been read. "Did I read ANY of them" is not the
    # question the claim rests on.
    seen_any = False
    read_all = True
    for rel in (_REQUIREMENTS_TXT, _PYPROJECT_TOML, _PACKAGE_JSON, "Pipfile", _POETRY_LOCK):
        p = repo / rel
        if not p.is_file():
            continue
        seen_any = True
        names = _declared_dependency_names(p)
        unread_surface = _dependency_surface_was_not_read(p)
        if names is None:
            # A file that did not PARSE keeps the old raw-text read, because absence of a parse is
            # not absence of a dependency. A file that parsed and declares under a table this
            # reader does not know gets no such guess: grepping it is what let a comment saying a
            # package was REJECTED read as proof that it is used.
            if not unread_surface and _raw_text_mentions(p, _LLM_SDK_HINTS):
                return p, True
            read_all = False
            continue
        if _names_mention_any(names, _LLM_SDK_HINTS):
            return p, True
        # Read some of it is not read all of it. Only a manifest whose every dependency surface was
        # recognised may be used to claim the repository declares no SDK.
        read_all = read_all and not unread_surface
    conclusive = seen_any and read_all
    return None, conclusive


def _raw_text_mentions(path: Path, hints: tuple[str, ...]) -> bool:
    """The pre-parser read, kept for the one case that still needs it: an unreadable manifest.

    A parser can refuse where a text search could not, and a refusal must not become a dependency
    the kit stops finding. So when the reader answers ``None`` the caller falls back here rather
    than to a verdict.
    """

    with contextlib.suppress(OSError):
        text = capped_repo_text(path).lower()
        return any(hint in text for hint in hints)
    return False


def _manifest_declares(path: Path, hints: tuple[str, ...]) -> bool:
    """True when ``path`` DECLARES a package matching ``hints``.

    A comment saying the team evaluated a package and rejected it used to satisfy this -- the
    strongest available statement that something is not used, read as proof that it is. The
    declaration is what carries the meaning, so that is what gets read; an unparseable manifest
    falls back to the old text search because absence of a parse is not absence of a dependency.
    """

    names = _declared_dependency_names(path)
    if names is None:
        return _raw_text_mentions(path, hints)
    return _names_mention_any(names, hints)


def _scan_for_llm_sdks(repo: Path) -> Path | None:
    for rel in (_REQUIREMENTS_TXT, _PYPROJECT_TOML, _PACKAGE_JSON, "Pipfile", _POETRY_LOCK):
        p = repo / rel
        if p.is_file() and _manifest_declares(p, _LLM_SDK_HINTS):
            return p
    return None


_POSTINSTALL_DANGER_HINTS: tuple[str, ...] = (
    "curl ",
    "wget ",
    "| sh",
    "| bash",
    "base64 -d",
    "base64 --decode",
    "process.env",
    "os.environ",
    "eval(",
    "exec(",
    "nc -e",
    "powershell -encoded",
    "iwr ",
    "invoke-webrequest",
)
_INTENDED_PURPOSE_HEADINGS: tuple[str, ...] = (
    "intended purpose",
    "intended use",
    "intended users",
    "limitations",
    "foreseeable misuse",
)
_OUTPUT_FILTER_HINTS: tuple[str, ...] = (
    "output_filter",
    "output-filter",
    "content_moderation",
    "content-moderation",
    "moderation_api",
    "openai.moderations",
    "guardrails",
    "nemoguardrails",
)
_RISK_MGMT_PATHS: tuple[str, ...] = (
    "risk-management.md",
    "RISKS.md",
    "docs/risk-management.md",
    "docs/RISKS.md",
)
_RISK_MGMT_HEADINGS: tuple[str, ...] = (
    "risk management",
    "risk assessment",
    "ai risk register",
)
_AI_AGENT_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".hg", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".venv", "__pycache__", "node_modules"}
)
_AI_AGENT_TEXT_PATTERNS: tuple[str, ...] = (
    "*.py",
    "*.js",
    "*.ts",
    "*.tsx",
    "*.mjs",
    "*.json",
    "*.yaml",
    "*.yml",
    "*.toml",
    "*.md",
)
_MCP_CONFIG_PATHS: tuple[str, ...] = (
    _MCP_JSON,
    "mcp.config.json",
    _DOT_MCP_JSON,
    ".mcp/config.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
)
_MCP_AUTH_HINTS: tuple[str, ...] = (
    "bearer",
    "oauth",
    "oidc",
    "jwt",
    "mtls",
    "mTLS",
    "api_key",
    "authorization",
    "token_audience",
    "validate_token",
)
_MCP_AUTH_DISABLED_HINTS: tuple[str, ...] = (
    '"auth": "none"',
    '"auth": none',
    "auth: none",
    "authn: none",
    "no_auth",
    "disable_auth",
    "token_passthrough",
    "token passthrough",
)
_AI_AGENT_TOOL_ALLOWLIST_PATHS: tuple[str, ...] = (
    "allowed_tools.yaml",
    "allowed_tools.yml",
    "allowed_tools.json",
    "tools.allowlist.yaml",
    "tools.allowlist.yml",
    "tools.yaml",
    "tools.yml",
    "tools.json",
    "agent-tools.yaml",
    "agent-tools.yml",
)
_AI_AGENT_TOOL_WILDCARD_HINTS: tuple[str, ...] = (
    "all_available_tools",
    "allow_all_tools",
    "tools: all",
    '"tools": "*"',
    '"tools": ["*"]',
    "tool_choice: auto_all",
)
_AI_AGENT_PROMPT_DIRS: tuple[str, ...] = ("prompts", "system_prompts", "system-prompts", "prompt-registry")
_AI_AGENT_HARDCODED_PROMPT_HINTS: tuple[str, ...] = (
    "system_prompt =",
    "systemprompt =",
    '"role": "system"',
    "'role': 'system'",
    "system_instruction =",
)
_AI_AGENT_TEST_PATTERNS: tuple[str, ...] = (
    "test_*prompt*injection*.*",
    "test_*jailbreak*.*",
    "test_*red_team*.*",
    "test_*redteam*.*",
    "test_*adversarial*.*",
)
_AI_AGENT_RATE_LIMIT_HINTS: tuple[str, ...] = (
    "rate_limit",
    "ratelimit",
    "quota",
    "max_requests",
    "requests_per_minute",
    "tokens_per_minute",
    "throttle",
)
_AI_AGENT_IDENTITY_HINTS: tuple[str, ...] = (
    "agent_identity",
    "service_account",
    "workload_identity",
    "managed_identity",
    "client_id",
    "oidc_audience",
    "token_audience",
    "subject_token",
)
_AI_AGENT_IDENTITY_ANTIPATTERNS: tuple[str, ...] = (
    "use_user_credentials",
    "user_token_passthrough",
    "token_passthrough",
    "pass_through_token",
)
_AI_AGENT_MODEL_HINTS: tuple[str, ...] = (
    "model",
    "openai",
    "anthropic",
    "claude",
    "gpt-",
    "gemini",
    "mistral",
    "llama",
)
_AI_AGENT_PINNED_MODEL_RE = re.compile(
    r"\b(?:claude-[\w.-]+-\d{8}|gpt-[\w.-]+-\d{4}-\d{2}-\d{2}|gemini-[\w.-]+-\d{8}|"
    r"mistral-[\w.-]+-\d{8}|llama-[\w.-]+(?:-\d+(?:\.\d+){1,2}|-v\d+))\b",
    re.IGNORECASE,
)


def _is_ai_agent_text_file(p: Path, repo_root: Path) -> bool:
    """True for a regular file not inside a skipped directory."""

    return p.is_file() and not any(part in _AI_AGENT_SKIP_DIRS for part in _parts_within_repo(p, repo_root))


def _iter_ai_agent_text_files(repo: Path) -> list[Path]:
    found: list[Path] = []
    for pat in _AI_AGENT_TEXT_PATTERNS:
        with contextlib.suppress(OSError):
            for p in sorted(repo.rglob(pat)):
                if _is_ai_agent_text_file(p, repo):
                    found.append(p)
                    if len(found) >= 200:
                        return found
    return found


def _read_lower(path: Path) -> str:
    with contextlib.suppress(OSError):
        return capped_repo_text(path).lower()
    return ""


#: Provider aliases that name a model family without dating it.
_AI_MODEL_ALIASES: tuple[str, ...] = ("gpt-", "claude", "gemini", "mistral", "llama")

#: A line carrying one of these does not claim the thing exists -- it says the opposite.
_NOT_DONE_MARKER_RE = re.compile(r"\b(?:todo|fixme|wip|xxx|tbd)\b", re.IGNORECASE)
_NOT_DONE_PHRASES: tuple[str, ...] = (
    "not implemented",
    "not yet implemented",
    "unimplemented",
    "not wired",
    "planned",
    "coming soon",
)

#: Trailing characters a value picks up from JSON, YAML and Python literals.
_VALUE_TRIM = " \t\r\n,;}])"

#: Every ``key: value`` / ``key = value`` on one line whose value is BARE, so `model: gpt-4o` and
#: `model: [gpt-4o]` are read. Every separator is scanned, not the first: an assignment in front
#: of a call used to hide the call, because in
#: ``resp = client.chat.completions.create(model="gpt-4o")`` the value of the FIRST binding is the
#: whole call expression.
#:
#: Quoted values are deliberately not matched here -- `_QUOTED_VALUE_RE` already reads them
#: wherever they sit, so handling them twice left a branch no input could reach.
_BINDING_VALUE_RE = re.compile(r"[:=]\s*([^\s,;)}\]'\"]+)")

#: Every quoted string on a line, wherever it sits. A model configured as a call default lives
#: here and nowhere a separator would find it: ``os.getenv("AGENT_MODEL", "claude-3-opus")``.
_QUOTED_VALUE_RE = re.compile(r"\"([^\"]*)\"|'([^']*)'")

#: What must follow an alias for it to be a model rather than a word. `claude` is a first name,
#: `claude-3-opus` is a model; `gpt-` is a prefix this module lists as a hint, `gpt-4o` is a model.
#:
#: A bare `-` counts, and it has to: `gemini-pro`, `mistral-large` and `claude-instant` are real
#: floating aliases with no number anywhere in them, and they are precisely what this control is
#: for. Requiring a digit here to keep `Claude-Bernard` out was tried and it deleted `gemini-pro`
#: from a `{"model": ...}` binding -- a true finding traded away for a false one. What separates
#: the surname from the model is not the value, it is the KEY. See `_MODEL_KEY`.
_MODEL_VERSION_START = "0123456789-."

#: What the line has to be ABOUT before any alias on it is read as configuration.
#:
#: HEAD required this word somewhere in the file, and dropping the requirement is what let prose
#: through: `Author: Claude-Bernard`, `topic: claude-related tooling` and a `- gpt-4o was released
#: last year` bullet each failed a repository with no AI in it at all. Scoped to the line here
#: rather than the file, which is strictly narrower than what HEAD accepted -- a `CHANGELOG.md`
#: that mentions a model somewhere no longer lends its anchor to every other line in the file.
#:
#: Substring, not equality: `models`, `MODEL_NAME`, `AGENT_MODEL` and `--model` all name one.
_MODEL_KEY = "model"

#: Punctuation that separates one value from the next inside a collection literal or a call, so
#: `[gpt-4o]` and `["gpt-4o"]` yield the identifier they contain.
_VALUE_SPLIT_RE = re.compile(r"[\s,;:=()\[\]{}'\"]+")


def _configured_value_mentions(text: str, aliases: Sequence[str]) -> bool:
    """True when ``text`` configures a model, as opposed to mentioning a vendor.

    This control has been wrong FOUR ways, each the correction of the last overshooting. The
    fourth was the repair for the third: requiring a "version" after the alias, while accepting a
    bare `-` as one, made every hyphenated word beginning with a vendor name a configured model.

    It first searched the whole file, so a changelog line saying the team REJECTED a model failed
    the repository under `--fail-on fail`. Requiring the name on the value side of a binding fixed
    that and demanded the alias be the ENTIRE value -- which lost `create(model="gpt-4o", ...)`,
    the commonest way anyone configures a model. Reading every binding on the line recovered it
    and tested CONTAINMENT, which failed four ordinary repositories: a French locale file saying
    `Bonjour Claude`, an npm `description` reading `Gemini-style CLI`, an `Author: Claude Bernard`
    line, and a changelog mentioning `llama`.

    So the question is neither "does the name appear" nor "is it the whole value". A model
    IDENTIFIER is an alias followed by a version, and it is one token: `claude` is a first name,
    `claude-3-opus` is a model. That distinction also retired a collection-opener special case
    invented for the previous round, which existed only to stop this module's own
    ``("gpt-", "claude")`` hint tuples reading as configuration -- bare aliases carry no version,
    so they are not identifiers either, wherever they sit.

    Quoted strings are read anywhere on the line, not only after a separator, because that is
    where a default lives: ``os.getenv("AGENT_MODEL", "claude-3-opus")`` configures the model that
    actually runs when the variable is unset.

    LIMITATION: prose that quotes an exact model identifier -- ``the "gpt-4o" model was rejected``
    -- still reads as configuration. Narrower than the original defect, which needed no quotes at
    all, and left standing rather than traded for another rule that loses a real binding.
    """

    lowered = [a.lower() for a in aliases]
    enclosing = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        tokens = line.split()
        # A YAML sequence entry is the one shape whose key is not on its own line, so it borrows
        # the anchor from the mapping that opened it. Everything else -- including a bullet that
        # turned out to be a sentence -- becomes the anchor for whatever follows it.
        entry = _is_a_lone_list_item(tokens)
        if not entry:
            enclosing = line
        if _MODEL_KEY not in (enclosing if entry else line).lower():
            continue
        for quoted in _QUOTED_VALUE_RE.finditer(line):
            candidate = quoted.group(1) if quoted.group(1) is not None else quoted.group(2)
            if _names_a_model(candidate or "", lowered):
                return True
        for match in _BINDING_VALUE_RE.finditer(line):
            if _names_a_model(match.group(1).strip(_VALUE_TRIM), lowered):
                return True
        # A flag separates its value with a SPACE, so `cmd: app --model gpt-4o` reaches neither
        # rule above -- the only separator on that line belongs to `cmd:`.
        #
        # `strict=False` deliberately: the two sequences differ in length by one by construction,
        # which is what pairs each token with the one before it.
        for preceding, candidate in zip(tokens, tokens[1:], strict=False):
            if preceding.startswith("-") and _names_a_model(candidate, lowered):
                return True
    return False


def _is_a_lone_list_item(tokens: Sequence[str]) -> bool:
    """True when *tokens* are a YAML sequence entry holding one value and nothing else.

    A trailing comment is part of the shape rather than an exception to it -- `- gpt-4o  # pinned`
    is one entry, and dropping it would leave the commonest annotated form of the very thing this
    rule exists to find reading as prose.
    """

    if len(tokens) < 2 or tokens[0] != "-":
        return False
    return len(tokens) == 2 or tokens[2].startswith("#")


def _names_a_model(value: str, aliases: Sequence[str]) -> bool:
    """True when *value* carries a model identifier: an alias with a version after it.

    Whitespace disqualifies the whole value before anything else is asked. A value with a space
    in it is a sentence, a description or a person's name, and every false FAIL this rule exists
    to prevent had one.
    """

    if not value or any(character.isspace() for character in value):
        return False
    for token in _VALUE_SPLIT_RE.split(value):
        lowered = token.lower()
        for alias in aliases:
            if lowered.startswith(alias) and (rest := lowered[len(alias) :]) and rest[0] in _MODEL_VERSION_START:
                return True
    return False


def _hint_on_a_line_that_claims_it_exists(text: str, hints: Sequence[str]) -> bool:
    """True when some line names a hint and does not, on that same line, say it is missing.

    The marker is read rather than the syntax, which is what keeps a docstring usable as
    evidence: a line describing behaviour that exists is not a `TODO`, and a `TODO` is not a
    conformance claim wherever it sits. One honest line is enough -- a pending note beside it
    does not retract it.
    """

    lowered_hints = [h.lower() for h in hints]
    for raw in text.splitlines():
        line = raw.lower()
        if not any(h in line for h in lowered_hints):
            continue
        if _NOT_DONE_MARKER_RE.search(line) or any(ph in line for ph in _NOT_DONE_PHRASES):
            continue
        return True
    return False


#: Keys a Dependabot or Renovate config uses to SELECT a package. Everything else in those files
#: -- descriptions, comments, ecosystem names -- is prose about packages, not a selector.
_UPDATE_SELECTOR_KEYS: frozenset[str] = frozenset(
    {
        "dependency-name",
        "dependency-names",
        "patterns",
        "matchPackageNames",
        "matchPackagePatterns",
        "matchDepNames",
        "matchDepPatterns",
        "matchSourceUrls",
    }
)

_REQUIREMENT_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")

#: The package name pip reads out of a VCS or archive URL, checked before the option-line skip
#: because `-e git+...#egg=name` is an option line that names a package.
#:
#: Both separators, matching pip's own `[#&]egg=`: a URL may carry `#subdirectory=src&egg=name`,
#: which is the order pip's documentation uses, and matching only `#egg=` dropped the SDK from a
#: line that really installs it. The caller strips trailing comments first -- `#` opens a fragment
#: only where no whitespace precedes it.
_EGG_FRAGMENT_RE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")


def _requirement_name(spec: str) -> str:
    """The package name a requirement specifier reduces to, lowercased.

    Extras, version operators and environment markers are all noise for the question the callers
    ask -- is this package declared -- so ``openai[datalib]>=1.2 ; python_version<'3.13'`` and
    ``openai`` have to answer the same.
    """

    match = _REQUIREMENT_NAME_RE.match(spec.strip())
    return match.group(0).lower() if match else ""


def _flatten_strings(value: object) -> set[str]:
    """Every string nested anywhere inside ``value``, lowercased.

    Dependabot nests a package name under ``allow[].dependency-name`` and Renovate under
    ``packageRules[].matchPackageNames[]``; neither nests it predictably enough to index. Only
    dict VALUES are walked -- a key named ``dependency-name`` is the selector, not the package.
    """

    if isinstance(value, str):
        return {value.strip().lower()} if value.strip() else set()
    if isinstance(value, dict):
        return {s for v in value.values() for s in _flatten_strings(v)}
    if isinstance(value, (list, tuple, set)):
        return {s for v in value for s in _flatten_strings(v)}
    return set()


def _has_content(path: Path) -> bool:
    """True when ``path`` is a file the kit can read and it carries something.

    Existing is not the same as being there: a zero-byte or whitespace-only artifact is the shape
    of a file someone created and never filled in. A file that cannot be read answers False --
    the kit has not seen content, so it must not claim any.

    This helper existed before the controls below used it, which is the whole defect. Measured
    on the tree at v10.0.22, one zero-byte file per repository and nothing else:

        DEP-UPDATE-001        renovate.json                   -> PASS  (assurance=deterministic)
        CRA-ART14-CSAF-001    .well-known/csaf                -> PASS
        LLM-AI-ACT-003        risk-management.md              -> PASS
        SEC-FUZZ-001          fuzz/target_fuzz.go             -> PASS
        AGENT-ASI-GOAL-001    prompts/system.md               -> PASS
        AUDIT-STREAM-060      .github/audit-log-streaming.yml -> PASS
        SLSA-SRC-005          (same)                          -> PASS
        SLSA-SRC-008          (same)                          -> PASS
        RELEASE-ARCHIVE-063   RELEASE_ARCHIVAL.md             -> PASS

    ``touch`` is the cheapest way there is to pass a control, and two of those nine are
    catalogued ``assurance: evidence-backed``, which promises more than a path existing.
    """

    with contextlib.suppress(OSError):
        return path.is_file() and bool(capped_repo_text(path).strip())
    return False


def _holds_a_non_empty_file(directory: Path) -> bool:
    """True when ``directory`` holds at least one readable file with content in it.

    A directory that cannot even be listed answers False for the same reason as ``_has_content``,
    and it fails one step earlier -- which is what a permission-denied mount actually does.
    """

    with contextlib.suppress(OSError):
        for candidate in directory.rglob("*"):
            if _has_content(candidate):
                return True
    return False


def _toml_document(path: Path) -> dict[str, Any] | None:
    """The parsed TOML mapping, or ``None`` when the file cannot be read or parsed."""

    with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
        return tomllib.loads(capped_repo_text(path))
    return None


def _poetry_dependency_names(poetry: dict[str, Any]) -> set[str]:
    """Package names from Poetry's own tables, including every ``group.<name>.dependencies``."""

    names: set[str] = set()
    for key in ("dependencies", "dev-dependencies"):
        table = poetry.get(key)
        if isinstance(table, dict):
            names.update(str(k).lower() for k in table)
    groups = poetry.get("group")
    if isinstance(groups, dict):
        for group in groups.values():
            # Poetry would reject a group that is not a table, but this reader is handed whatever
            # is on disk: raising here would be exit 3 on a manifest the adopter merely typo'd.
            if not isinstance(group, dict):
                continue
            table = group.get("dependencies")
            if isinstance(table, dict):
                names.update(str(k).lower() for k in table)
    return names


def _pyproject_dependency_names(path: Path) -> set[str] | None:
    """Declared names, or ``None`` when no dependency table in this file was recognised.

    ``None`` separates "this project declares nothing" from "its dependencies live somewhere this
    reader does not know". Both are valid TOML, and reading the second as the first is how a
    repository declaring ``openai`` under ``[tool.pdm.dev-dependencies]`` came to be announced as
    one the LLM controls do not apply to -- the positive claim, in the state no summary counts.

    The caller already knows what to do with ``None``: it falls back to the raw-text read, exactly
    as it does for a file that would not parse, and it declines to call the repository conclusive.
    That covers the layout nobody has written yet as well as the two added below.
    """

    data = _toml_document(path)
    if data is None:
        return None
    names, recognised = _pyproject_reading(data)
    return names if recognised else None


def _pyproject_reading(data: dict[str, Any]) -> tuple[set[str], bool]:
    """Names declared by a parsed ``pyproject.toml``, and whether any surface was recognised."""

    names: set[str] = set()
    recognised = False
    project = data.get("project")
    if isinstance(project, dict):
        # PEP 621 makes `dependencies` optional and its absence means none, so the table being
        # here is itself the answer -- this branch must set the flag even when it adds no names.
        recognised = True
        names.update(_flatten_specs(project.get("dependencies")))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for extra in optional.values():
                names.update(_flatten_specs(extra))
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        recognised = True
        for group in groups.values():
            names.update(_flatten_specs(group))
    tool = data.get("tool")
    if isinstance(tool, dict):
        tool_names, tool_recognised = _tool_table_dependency_names(tool)
        names.update(tool_names)
        recognised = recognised or tool_recognised
    return names, recognised


def _tool_table_dependency_names(tool: dict[str, Any]) -> tuple[set[str], bool]:
    """Dependencies under ``[tool.*]``, and whether any table there was recognised.

    Poetry, PDM and Hatch each put them somewhere different, and a file carrying only
    ``[tool.ruff]`` has said nothing about dependencies at all. The flag is what carries that
    difference back to the caller.
    """

    names: set[str] = set()
    recognised = False
    poetry = tool.get("poetry")
    if isinstance(poetry, dict):
        recognised = True
        names.update(_poetry_dependency_names(poetry))
    pdm = tool.get("pdm")
    if isinstance(pdm, dict) and isinstance(dev := pdm.get("dev-dependencies"), dict):
        recognised = True
        for group in dev.values():
            names.update(_flatten_specs(group))
    hatch = tool.get("hatch")
    if isinstance(hatch, dict) and isinstance(envs := hatch.get("envs"), dict):
        for env in envs.values():
            if isinstance(env, dict):
                recognised = True
                names.update(_flatten_specs(env.get("dependencies")))
                names.update(_flatten_specs(env.get("extra-dependencies")))
    for spec_list_tool in ("uv", "rye"):
        table = tool.get(spec_list_tool)
        if isinstance(table, dict):
            recognised = True
            names.update(_flatten_specs(table.get("dev-dependencies")))
            names.update(_flatten_specs(table.get("dependencies")))
    pixi = tool.get("pixi")
    if isinstance(pixi, dict):
        recognised = True
        # pixi names each package as a KEY mapped to a version constraint, the way Poetry and
        # Pipfile do, rather than as a list of specifiers.
        for key in ("dependencies", "pypi-dependencies"):
            table = pixi.get(key)
            if isinstance(table, dict):
                names.update(str(package).lower() for package in table)
    return names, recognised


#: The `[tool.*]` tables whose dependency layout ``_tool_table_dependency_names`` actually reads.
_KNOWN_PACKAGING_TOOLS: frozenset[str] = frozenset({"poetry", "pdm", "hatch", "uv", "rye", "pixi"})

#: What makes a `[tool.*]` subtree look like it declares dependencies. Only this word: setuptools
#: writes ``packages`` for what to SHIP, and treating that as a dependency table would make every
#: setuptools project permanently unsure of itself.
_DEPENDENCY_KEY_MARKER = "dependencies"


def _dependency_surface_was_not_read(path: Path) -> bool:
    """True when a manifest PARSED and the reader still did not find where it declares anything.

    The completeness question, asked per TABLE rather than per file. Per file was wrong twice
    over: `[project]` with an empty list marked the whole manifest conclusive, so
    ``[tool.uv].dev-dependencies = ["openai"]`` beside it vanished; and a manifest that recognised
    nothing fell through to a raw-text read, where ``# we evaluated openai and rejected it``
    became a PASS -- the comment-decides-the-verdict class, reopened by its own repair.

    Two shapes answer True. A manifest whose dependency surface is recognised nowhere: valid TOML
    that never says where its packages come from. And a manifest carrying a `[tool.*]` table with
    a ``dependencies`` key under a name whose layout is not read above -- a packaging tool nobody
    has taught this reader yet.

    A file that did not parse answers False on purpose. There the raw-text read is still the
    honest fallback, because absence of a parse is not absence of a dependency.
    """

    if path.name.lower() != _PYPROJECT_TOML:
        return False
    data = _toml_document(path)
    if not isinstance(data, dict):
        return False
    _names, recognised = _pyproject_reading(data)
    if not recognised:
        return True
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return False
    return any(
        str(name).lower() not in _KNOWN_PACKAGING_TOOLS and _mentions_a_dependency_table(subtree)
        for name, subtree in tool.items()
    )


def _mentions_a_dependency_table(node: object, depth: int = 0) -> bool:
    """Whether *node* carries a ``dependencies`` key anywhere in the few levels a tool nests it."""

    if depth > 3 or not isinstance(node, dict):
        return False
    return any(
        _DEPENDENCY_KEY_MARKER in str(key).lower() or _mentions_a_dependency_table(value, depth + 1)
        for key, value in node.items()
    )


def _flatten_specs(value: object) -> set[str]:
    """Requirement specifiers reduced to package names, from a list of strings."""

    return {name for spec in _flatten_strings(value) if (name := _requirement_name(spec))}


def _pipfile_names(path: Path) -> set[str] | None:
    """Package names from a ``Pipfile``'s two dependency tables."""

    data = _toml_document(path)
    if data is None:
        return None
    names: set[str] = set()
    for key in ("packages", "dev-packages"):
        table = data.get(key)
        if isinstance(table, dict):
            names.update(str(k).lower() for k in table)
    return names


def _poetry_lock_names(path: Path) -> set[str] | None:
    """Package names from the ``[[package]]`` array of a ``poetry.lock``."""

    data = _toml_document(path)
    if data is None:
        return None
    packages = data.get("package")
    if not isinstance(packages, list):
        return set()
    return {str(p["name"]).lower() for p in packages if isinstance(p, dict) and isinstance(p.get("name"), str)}


def _requirements_names(path: Path) -> set[str] | None:
    """Package names from a ``requirements.txt``, skipping comments and option lines."""

    with contextlib.suppress(OSError):
        declared: set[str] = set()
        for raw in capped_repo_text(path).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # `#` opens a comment when whitespace precedes it and a URL fragment when it does not
            # -- pip draws the line the same way. Searching the raw line for an egg fragment let
            # `httpx==0.27  # we do not use #egg=openai here` declare openai: the
            # comment-decides-the-verdict class, walking back in through its own repair.
            # No emptiness check after the split: a line that strips to nothing here began with
            # `#` and was skipped above, so the guard could not fire. The coverage floor found it.
            line = line.split(" #", 1)[0].split("\t#", 1)[0].strip()
            # A VCS checkout carries its package name in the URL's egg fragment and nowhere else,
            # so `-e git+https://...#egg=openai` declares `openai` as plainly as a pinned line
            # does. Skipping every option line lost it. The other option lines still go: `-r`,
            # `-c`, `--hash` and `--index-url` name a file or a value, never a package, and
            # reading them would make `-r base.txt` declare a package called "base".
            if egg := _EGG_FRAGMENT_RE.search(line):
                declared.add(egg.group(1).lower())
                continue
            if line.startswith("-"):
                continue
            if name := _requirement_name(line):
                declared.add(name)
        return declared
    return None


def _package_json_names(path: Path) -> set[str] | None:
    """Package names from every dependency map of a ``package.json``.

    A root that is not an object is a refusal rather than an empty answer: the file is a
    ``package.json`` by name and the reader could not find the shape it needs in it.
    """

    with contextlib.suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
        data = json.loads(capped_repo_text(path))
        if not isinstance(data, dict):
            return None
        names: set[str] = set()
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            table = data.get(key)
            if isinstance(table, dict):
                names.update(str(k).lower() for k in table)
        return names
    return None


#: filename -> the reader that understands it. A name absent here is a refusal, not an empty set.
_MANIFEST_READERS: dict[str, Callable[[Path], set[str] | None]] = {
    _PYPROJECT_TOML: _pyproject_dependency_names,
    "pipfile": _pipfile_names,
    _POETRY_LOCK: _poetry_lock_names,
    _REQUIREMENTS_TXT: _requirements_names,
    _PACKAGE_JSON: _package_json_names,
}


def _declared_dependency_names(path: Path) -> set[str] | None:
    """Package names a manifest DECLARES, or ``None`` when the file could not be read.

    The three answers matter and only two of them are claims. A name set says what is declared;
    an empty set says the manifest declares nothing; ``None`` says the reader could not tell. If
    a refusal came back as the empty set, a broken ``pyproject.toml`` would read as "this
    repository declares no LLM SDK" -- a statement about the repository nobody established.
    """

    reader = _MANIFEST_READERS.get(path.name.lower())
    return reader(path) if reader is not None else None


def _update_config_names(path: Path) -> set[str] | None:
    """Package selectors a Dependabot/Renovate config names, or ``None`` when unreadable.

    There is no filename allow-list here: callers only ever hand this a Dependabot or Renovate
    path, so a shape it does not recognise parses and simply carries no selector keys. ``set()``
    is the honest answer for that -- read, and it names nothing.
    """

    with contextlib.suppress(OSError, UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError):
        # ``utf-8-sig`` rather than ``utf-8``: it strips a byte-order mark and is identical when
        # there is none. ``json.loads`` rejects a leading U+FEFF outright, and this reader's
        # ``None`` then reaches a caller that -- correctly, for a file it truly cannot read --
        # falls back to scanning raw text. A BOM'd ``renovate.json`` naming an SDK only in prose
        # therefore PASSED, which is the comment-decides-the-verdict behaviour a fix removed.
        # PyYAML tolerates the mark, so only the JSON half was ever affected.
        text = capped_evidence_text(path)
        data = json.loads(text) if path.suffix.lower() == ".json" else safe_load(text)
        # This reader does not go through ``load_yaml_file``, so it carries the expansion guard
        # itself. Measured before the guard existed: a 360-byte Dependabot file whose aliases
        # expand to 16.8M nodes cost ``_selectors_in`` 7.4 seconds. ``None`` is the reader's
        # existing "could not read this" answer, which is the honest one here.
        if overexpanded_reason(data, label=f"update config '{path.name}'") is not None:
            return None
        return _selectors_in(data)
    return None


def _selectors_in(value: object) -> set[str]:
    """Walk a parsed config and collect the values of every package-selecting key."""

    names: set[str] = set()
    if isinstance(value, dict):
        for key, nested in value.items():
            if str(key) in _UPDATE_SELECTOR_KEYS:
                names.update(_flatten_strings(nested))
            else:
                names.update(_selectors_in(nested))
    elif isinstance(value, (list, tuple)):
        for nested in value:
            names.update(_selectors_in(nested))
    return names


def _names_mention_any(names: set[str], hints: tuple[str, ...]) -> bool:
    """True when a declared name or selector carries one of ``hints``.

    Substring rather than equality because a selector is often a pattern (``langchain*``) and a
    package is often a family member (``langchain-openai``).
    """

    return any(hint in name for name in names for hint in hints)


def _find_any_text_hint(repo: Path, hints: tuple[str, ...]) -> list[Path]:
    matched: list[Path] = []
    normalized = tuple(h.lower() for h in hints)
    for p in _iter_ai_agent_text_files(repo):
        text = _read_lower(p)
        if text and any(h in text for h in normalized):
            matched.append(p)
            if len(matched) >= 5:
                break
    return matched


def _find_prompt_registry(repo: Path) -> Path | None:
    for rel in _AI_AGENT_PROMPT_DIRS:
        p = repo / rel
        if p.is_dir():
            return p
    return None


def _codeowners_text(repo: Path) -> tuple[Path, str] | None:
    """The CODEOWNERS GitHub would use, lowercased, or ``None`` when there is none.

    The search itself lives in ``_codeowners_file`` so that this reader and GOV-COWN-003
    cannot disagree about which file decides. They used to: this one listed the repository
    root before ``.github/``, which is not the order GitHub reads them in.
    """

    p = _codeowners_file(repo)
    if p is None:
        return None
    return p, _read_lower(p)


def _codeowners_covers_prompt_path(repo: Path, prompt_dir: Path) -> tuple[Path, bool] | None:
    entry = _codeowners_text(repo)
    if entry is None:
        return None
    owner_file, text = entry
    rel = prompt_dir.relative_to(repo).as_posix().lower()
    return owner_file, rel in text or f"/{rel}" in text or "*" in text


def _ai_agent_evidence_path(ctx: EvalContext, filename: str) -> Path:
    return ctx.repo_root / _KIT_DIR / "evidence" / "ai-agent" / filename


def _load_ai_agent_evidence(
    ctx: EvalContext,
    filename: str,
    evidence_name: str,
) -> tuple[Path, dict[str, Any] | None, EvalOutcome | None]:
    evidence = _ai_agent_evidence_path(ctx, filename)
    if not evidence.is_file():
        return (
            evidence,
            None,
            EvalOutcome(
                status=ControlStatus.MANUAL_REVIEW_REQUIRED,
                reason=f"No .oss-policy-kit/evidence/ai-agent/{filename} evidence file present.",
                remediation=f"Create {filename} using schema_version=ai-agent-baseline/v1.",
                evidence_sources=[],
                confidence="medium",
            ),
        )
    data, error, placeholders = _validate_json_evidence(
        evidence,
        schema_loader=_ai_agent_baseline_schema,
        evidence_name=evidence_name,
    )
    if error:
        return (
            evidence,
            None,
            EvalOutcome(
                status=ControlStatus.MANUAL_REVIEW_REQUIRED,
                reason=error,
                remediation="Fix the evidence JSON to match evidence-ai-agent-baseline.schema.json.",
                evidence_sources=[str(evidence.resolve())],
                confidence="low",
            ),
        )
    ph = _evidence_placeholder_outcome(evidence, placeholders)
    if ph is not None:
        return evidence, None, ph
    return evidence, data, None


_PUBLISH_KEYWORDS: tuple[str, ...] = (
    "pypi.org",
    "pypi-publish",
    "pypa/gh-action-pypi-publish",
    "twine upload",
    "npm publish",
    "actions/setup-node",  # weak; refined by NPM_TOKEN absence in PUBLISH-OIDC-002
    "gem push",
    "rubygems-publish",
    "cargo publish",
    "rubygems_api_key",
)
_OIDC_TOKEN_PATTERN = re.compile(r"id-token:\s*write", re.IGNORECASE)
_LONG_LIVED_PASSWORD_PATTERN = re.compile(
    r"\b(NPM_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|RUBYGEMS_API_KEY|CARGO_REGISTRY_TOKEN|password:\s*\$\{\{?\s*secrets\.)",
    re.IGNORECASE,
)
_NPM_PROVENANCE_PATTERN = re.compile(r"(--provenance\b|provenance:\s*true)", re.IGNORECASE)


def _publish_workflows(paths: list[Path]) -> tuple[list[Path], list[Path]]:
    """Return (workflows that look like publish workflows, workflows nobody could read).

    The second list is what makes the first honest. Discovery here is a keyword scan, so a
    workflow that arrives as mojibake matches no keyword and drops out silently -- and five
    controls then answer "No publish workflow detected" about a repository that publishes.

    Measured before the second list existed, on the `oss-publish-readiness-1` profile over two
    repositories whose `publish.yml` differed only in its encoding:

        PUBLISH-OIDC-001        FAIL -> NOT_APPLICABLE
        PUBLISH-OIDC-002        FAIL -> NOT_APPLICABLE
        PUBLISH-OIDC-003        FAIL -> NOT_APPLICABLE
        SCANNER-INTEGRITY-001   FAIL -> NOT_APPLICABLE
        WORM-PUBLISH-SCOPE-001  PASS -> NOT_APPLICABLE

    exit 1 -> exit 0. And `--fail-on degraded`, which this project documents as the operator's
    conservative setting, does not close it either: it counts `fail` and
    `manual-review-required`, and every one of those five landed in `not-applicable`.
    """

    out: list[Path] = []
    unread: list[Path] = []
    for p in paths:
        read = read_repo_text(p, label="Workflow")
        if read.unread:
            unread.append(p)
            continue
        if any(kw in read.text.lower() for kw in _PUBLISH_KEYWORDS):
            out.append(p)
    return out, unread


def unread_candidates_outcome(unread: list[Path], *, what: str, remediation: str | None = None) -> EvalOutcome | None:
    """Withdraw a not-applicable that rests on a candidate nobody read, or ``None`` to proceed.

    The counterpart to ``unread_sources_withdrawal`` for controls whose applicability -- not just
    their verdict -- is decided by scanning files. Answering `not-applicable` is a positive claim
    about the repository ("this does not apply here"), and a control that reaches it by not
    finding a keyword in a file it never read has not established it.
    """

    if not unread:
        return None
    names = ", ".join(sorted(p.name for p in unread[:5]))
    more = f" and {len(unread) - 5} more" if len(unread) > 5 else ""
    return EvalOutcome(
        status=ControlStatus.MANUAL_REVIEW_REQUIRED,
        reason=(
            f"Whether {what} could not be established: {names}{more} was never read, so the "
            "files that would have answered it were not scanned."
        ),
        remediation=(
            remediation
            or "Save the listed file(s) as UTF-8, or as UTF-16/UTF-32 with a byte-order mark, "
            "keep them under the input size cap, and re-run evaluation."
        ),
        evidence_sources=[str(p.resolve()) for p in unread],
        confidence="low",
    )


_COMMIT_SIGNATURE_HINTS: tuple[str, ...] = (
    "required_signatures",
    "require_signatures",
    "requiresignaturecommits",
    "signed-commits",
    "signed commits",
    "gpg verify-commit",
    "git verify-commit",
    "require_signed_commits",
)


def _read_first_existing(repo: Path, relpaths: tuple[str, ...]) -> tuple[Path | None, str]:
    """Return ``(path, lowercased_text)`` for the first readable file, else ``(None, "")``."""
    for rel in relpaths:
        p = repo / rel
        if p.is_file():
            with contextlib.suppress(OSError):
                return p, capped_repo_text(p).lower()
    return None, ""


def _load_ai_system_doc(ctx: EvalContext) -> tuple[dict[str, Any] | None, Path]:
    p = ctx.repo_root / _KIT_DIR / "evidence" / "ai-system-technical-doc.json"
    if not p.is_file():
        return None, p
    with contextlib.suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
        data = json.loads(capped_evidence_text(p) or "null")
        if isinstance(data, dict):
            return cast(dict[str, Any], data), p
    return None, p


def _annex_iv_section(ctx: EvalContext, field: str, label: str, remediation: str) -> EvalOutcome:
    data, p = _load_ai_system_doc(ctx)
    oversized = oversized_evidence_outcome(p, label="AI system documentation")
    if oversized is not None:
        return oversized
    if data is None:
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=(
                f"No ai-system-technical-doc.json evidence; Annex IV {label} cannot be verified. "
                "Advisory only — the kit does NOT substitute for an EU AI Act conformity assessment."
            ),
            remediation=remediation,
            evidence_sources=[],
            confidence="medium",
        )
    value = data.get(field)
    populated = (isinstance(value, str) and value.strip() != "") or (isinstance(value, (list, dict)) and len(value) > 0)
    if populated:
        return EvalOutcome(
            status=ControlStatus.PASS,
            reason=f"Annex IV {label} documented in ai-system-technical-doc.json (field '{field}').",
            remediation="Keep the technical documentation current as the AI system evolves.",
            evidence_sources=[str(p.resolve())],
            confidence="medium",
            evidence_collection_method=EvidenceCollectionMethod.MANUAL,
        )
    return EvalOutcome(
        status=ControlStatus.FAIL,
        reason=f"ai-system-technical-doc.json present but Annex IV {label} (field '{field}') is empty or missing.",
        remediation=remediation,
        evidence_sources=[str(p.resolve())],
        confidence="medium",
        evidence_collection_method=EvidenceCollectionMethod.MANUAL,
    )


_OSV_SARIF_RELPATH = ".oss-policy-kit/evidence/sast/osv-scanner.sarif.json"


def _safe_float(raw: Any) -> float | None:
    """Coerce a value to float, returning None for None / non-numeric / non-finite input.

    A non-finite value (``inf``/``nan``, e.g. from a SARIF ``epss_score: 1e400`` or
    ``"NaN"``) must not survive: ``inf`` would always clear an EPSS/CVSS threshold and
    ``nan`` compares false to every threshold, silently warping the KEV/high-EPSS
    classification. Mirrors ``finding_sarif._safe_float``.
    """

    if raw is None:
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _classify_epss_kev_result(
    result: Any, epss_threshold: float, cvss_threshold: float
) -> tuple[str | None, str | None]:
    """Return ``(kev_ident, high_epss_ident)`` for one SARIF result (each None when not applicable)."""

    if not isinstance(result, dict):
        return None, None
    props = result.get("properties")
    if not isinstance(props, dict):
        return None, None
    ident = str(result.get("ruleId") or props.get("cve") or props.get("id") or "finding")
    kev_flag = props.get("kev")
    kev_str = kev_flag.strip().lower() if isinstance(kev_flag, str) else ""
    is_kev = kev_flag in (True, 1) or kev_str in {"true", "yes", "1"}
    epss_val = _safe_float(props.get("epss_score", props.get("epss")))
    cvss_val = _safe_float(props.get("cvss_score", props.get("security-severity")))
    is_high_epss = (
        epss_val is not None and epss_val >= epss_threshold and (cvss_val is None or cvss_val >= cvss_threshold)
    )
    return (ident if is_kev else None), (ident if is_high_epss else None)


class SarifEpssKevScan(NamedTuple):
    """What one pass over an OSV SARIF could establish about KEV / EPSS.

    ``saw_kev_property`` and ``saw_epss_property`` exist because an empty ``kev`` list
    has two completely different meanings, and the caller was reading both as the
    reassuring one: "enrichment ran and flagged nothing" versus "this SARIF carries no
    enrichment at all". Plain ``osv-scanner --format sarif`` emits no ``properties.kev``,
    so the second case is the common one -- and the kit was answering it with
    PASS / confidence=high / assurance=evidence-backed on a file containing Log4Shell.

    Errors keep index 2 so ``scan(...)[2]`` still reads the error.
    """

    kev: list[str]
    high_epss: list[str]
    error: str | None
    saw_kev_property: bool = False
    saw_epss_property: bool = False


def _result_carries_enrichment(result: Any) -> tuple[bool, bool]:
    """Whether one SARIF result carries a KEV / an EPSS property at all, any value."""

    if not isinstance(result, dict):
        return False, False
    props = result.get("properties")
    if not isinstance(props, dict):
        return False, False
    return "kev" in props, ("epss_score" in props or "epss" in props)


def _scan_sarif_epss_kev(
    sarif_path: Path, *, epss_threshold: float = 0.5, cvss_threshold: float = 7.0
) -> SarifEpssKevScan:
    """Scan SARIF ``result.properties`` for KEV flags and high-EPSS findings."""
    try:
        doc = json.loads(capped_evidence_text(sarif_path, label="SARIF", limit=MAX_SARIF_BYTES) or "null")
    except BAD_INPUT_ERRORS as exc:
        return SarifEpssKevScan([], [], f"Could not read SARIF: {bad_input_detail(exc)}")
    if not isinstance(doc, dict):
        return SarifEpssKevScan([], [], "SARIF top-level is not an object.")
    kev: list[str] = []
    high_epss: list[str] = []
    saw_kev = False
    saw_epss = False
    for result in _iter_sarif_results(doc):
        has_kev, has_epss = _result_carries_enrichment(result)
        saw_kev = saw_kev or has_kev
        saw_epss = saw_epss or has_epss
        kev_id, high_id = _classify_epss_kev_result(result, epss_threshold, cvss_threshold)
        if kev_id is not None:
            kev.append(kev_id)
        if high_id is not None:
            high_epss.append(high_id)
    return SarifEpssKevScan(kev, high_epss, None, saw_kev, saw_epss)


def _branch_protection_evidence(ctx: EvalContext) -> tuple[dict[str, Any] | None, Path]:
    p = ctx.repo_root / _KIT_DIR / "evidence" / "branch-protection.json"
    if not p.is_file():
        return None, p
    with contextlib.suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
        data = json.loads(capped_evidence_text(p) or "null")
        if isinstance(data, dict):
            return cast(dict[str, Any], data), p
    return None, p


_MCP_CONFIG_FILES: tuple[str, ...] = (_MCP_JSON, _DOT_MCP_JSON, "mcp_server.json", "server.json")
_MCP_DEP_HINTS: tuple[str, ...] = (
    "modelcontextprotocol",
    "model-context-protocol",
    "fastmcp",
    "mcp-server",
    '"mcp"',
    "mcp[",
)


def _mcp_applicable(repo: Path) -> tuple[bool, list[Path]]:
    found: list[Path] = []
    for rel in _MCP_CONFIG_FILES:
        p = repo / rel
        if p.is_file():
            found.append(p)
    for rel in (_PYPROJECT_TOML, _PACKAGE_JSON, _REQUIREMENTS_TXT):
        p = repo / rel
        if p.is_file():
            with contextlib.suppress(OSError):
                text = capped_repo_text(p).lower()
                if any(h in text for h in _MCP_DEP_HINTS):
                    found.append(p)
    if (repo / ".mcp").is_dir():
        found.append(repo / ".mcp")
    return (len(found) > 0, found)


def _mcp_na(reason_kind: str) -> EvalOutcome:
    return EvalOutcome(
        status=ControlStatus.NOT_APPLICABLE,
        reason=f"No MCP server detected (no mcp.json / MCP dependency); {reason_kind} check does not apply.",
        remediation="No action required unless this repository hosts an MCP server.",
        evidence_sources=[],
        confidence="high",
    )


def _mcp_text_signal(repo: Path, found: list[Path], needles: tuple[str, ...]) -> Path | None:
    scan: list[Path] = list(found)
    for rel in (_README_MD, _SECURITY_MD, "docs/mcp-server-security.md", _MCP_JSON, _DOT_MCP_JSON):
        p = repo / rel
        if p.is_file() and p not in scan:
            scan.append(p)
    for p in scan:
        if p.is_dir():
            continue
        with contextlib.suppress(OSError):
            text = capped_repo_text(p).lower()
            if any(n in text for n in needles):
                return p
    return None


_AGENT_DEP_HINTS: tuple[str, ...] = (
    "langchain",
    "langgraph",
    "autogen",
    "crewai",
    "llama-index",
    "llamaindex",
    "openai-agents",
    "semantic-kernel",
    "agno",
    "pydantic-ai",
    "smolagents",
)
_AGENT_PATH_HINTS: tuple[str, ...] = ("agents", "agent.py", "agent.ts", "system_prompt", "prompts")


def _agentic_applicable(repo: Path) -> tuple[bool, list[Path]]:
    found: list[Path] = []
    for rel in (_PYPROJECT_TOML, _PACKAGE_JSON, _REQUIREMENTS_TXT):
        p = repo / rel
        # A comment must not switch the twelve agentic controls on -- but a manifest the parser
        # cannot read must not switch them off either, so the refusal keeps the old raw read.
        if p.is_file() and _manifest_declares(p, _AGENT_DEP_HINTS):
            found.append(p)
    for rel in _AGENT_PATH_HINTS:
        p = repo / rel
        if p.exists():
            found.append(p)
    mcp_applicable, mcp_found = _mcp_applicable(repo)
    if mcp_applicable:
        found.extend(mcp_found)
    return (len(found) > 0, found)


def _agentic_na(asi: str) -> EvalOutcome:
    return EvalOutcome(
        status=ControlStatus.NOT_APPLICABLE,
        reason=f"No agentic-AI framework detected; {asi} check does not apply.",
        remediation="No action required unless this repository ships an AI agent.",
        evidence_sources=[],
        confidence="high",
    )


def _agentic_signal(
    repo: Path, found: list[Path], needles: tuple[str, ...], extra_docs: tuple[str, ...] = ()
) -> Path | None:
    scan: list[Path] = []
    for rel in (_README_MD, _SECURITY_MD, *extra_docs):
        p = repo / rel
        if p.is_file():
            scan.append(p)
    for p in found:
        if p.is_file() and p not in scan:
            scan.append(p)
    for p in scan:
        with contextlib.suppress(OSError):
            text = capped_repo_text(p).lower()
            if any(n in text for n in needles):
                return p
    return None


_DISTROLESS_MARKERS: tuple[str, ...] = (
    "gcr.io/distroless",
    "cgr.dev/chainguard",
    "chainguard/",
    "wolfi-base",
    "chainguard-base",
    "scratch",
    "distroless",
)
_SCANNER_ACTION_HINTS: tuple[str, ...] = (
    "aquasecurity/trivy-action",
    "trivy-action",
    "anchore/scan-action",
    "anchore/sbom-action",
    "github/codeql-action",
    "returntocorp/semgrep",
    "semgrep/semgrep",
    "snyk/actions",
    "checkmarx",
    "gitleaks/gitleaks-action",
    "zaproxy",
    "grype",
)
_SHA_PIN_PATTERN = re.compile(r"@[0-9a-f]{40}\b")

__all__ = [
    "Any",
    "EVIDENCE_PREVIEW_LIMIT",
    "unchecked_workflows_note",
    "AwsCiAnalysis",
    "AzurePipelineAnalysis",
    "Callable",
    "ControlStatus",
    "Draft202012Validator",
    "EvalContext",
    "EvalOutcome",
    "EvidenceCollectionMethod",
    "GitLabCiAnalysis",
    "NO_AWS_BUILDSPEC_REASON",
    "NO_AZURE_PIPELINES_REASON",
    "Path",
    "preview_evidence_paths",
    "ScorecardBundle",
    "UTC",
    "ValidationError",
    "WorkflowAnalysis",
    "_AGENT_DEP_HINTS",
    "_AGENT_PATH_HINTS",
    "_AI_AGENT_HARDCODED_PROMPT_HINTS",
    "_AI_AGENT_IDENTITY_ANTIPATTERNS",
    "_AI_AGENT_IDENTITY_HINTS",
    "_AI_AGENT_MODEL_HINTS",
    "_AI_AGENT_PINNED_MODEL_RE",
    "_AI_AGENT_PROMPT_DIRS",
    "_AI_AGENT_RATE_LIMIT_HINTS",
    "_AI_AGENT_SKIP_DIRS",
    "_AI_AGENT_TEST_PATTERNS",
    "_AI_AGENT_TEXT_PATTERNS",
    "_AI_AGENT_TOOL_ALLOWLIST_PATHS",
    "_AI_AGENT_TOOL_WILDCARD_HINTS",
    "_AI_SECURITY_HEADINGS",
    "_AUDIT_STREAM_SIGNAL_KEYWORDS",
    "_AUDIT_STREAM_SIGNAL_PATHS",
    "_AZURE_BP_SUPPORT_KEYS",
    "_AZURE_GOV_SUPPORT_KEYS",
    "_BSI_CPE_PATTERN",
    "_BSI_HASH_PATTERN",
    "_BSI_LICENSE_PATTERN",
    "_BSI_PURL_PATTERN",
    "_BSI_SUPPLIER_PATTERN",
    "_BSI_VULN_PATTERN",
    "_CODEQL_ACTION_PATTERNS",
    "_COMMIT_SIGNATURE_HINTS",
    "_DIGEST_PLACEHOLDER_REASON",
    "_DISCLOSURE_SLA_KEYWORDS",
    "_DISTROLESS_MARKERS",
    "_DOCKER_FROM_RE",
    "docker_from_instructions",
    "_EVIDENCE_EXPIRY_WARN_DAYS",
    "_EVIDENCE_MAX_AGE_DAYS",
    "_GITIGNORE_SECRET_FRAGMENTS",
    "_HARDEN_RUNNER_PATTERNS",
    "_IMAGE_SCAN_TOKENS",
    "_INTENDED_PURPOSE_HEADINGS",
    "_INVALID_DIGEST_REASON",
    "_KEYWORD_CI_SIGNAL_WARN",
    "_LLM_SDK_HINTS",
    "_LONG_LIVED_CLOUD_SECRET_SNIPPETS",
    "_LONG_LIVED_PASSWORD_PATTERN",
    "_MAX_SARIF_JSON_DEPTH",
    "_MCP_AUTH_DISABLED_HINTS",
    "_MCP_AUTH_HINTS",
    "_MCP_CONFIG_FILES",
    "_MCP_CONFIG_PATHS",
    "_MCP_DEP_HINTS",
    "_NPM_PROVENANCE_PATTERN",
    "_OIDC_TOKEN_PATTERN",
    "_OSV_SARIF_RELPATH",
    "_OUTPUT_FILTER_HINTS",
    "_PIN_REQ_PIN",
    "_POSTINSTALL_DANGER_HINTS",
    "_PROV_VERIFY_FILES",
    "_PUBLISH_KEYWORDS",
    "_RELEASE_ARCHIVE_KEYWORDS",
    "_RELEASE_ARCHIVE_SIGNAL_PATHS",
    "_REQUIRED_BRANCH_PROTECTION_FLAGS",
    "_REUSABLE_WORKFLOW_USES_LINE",
    "_RISK_MGMT_HEADINGS",
    "_RISK_MGMT_PATHS",
    "_ROOT_USER_RE",
    "_SAST_SEMGREP_EVIDENCE_FILENAME",
    "_SAST_SEMGREP_SCHEMA_PREFIX",
    "_SBOM_FORMAT_MARKERS",
    "_SCANNER_ACTION_HINTS",
    "_SCORECARD_MIN_SCORE",
    "_SECRET_SCAN_EXTRA_PATTERNS",
    "_SECRET_SCAN_TOKENS",
    "_SELF_HOSTED_PATTERN",
    "_SHA_PIN_PATTERN",
    "_STRICT_AWS_CODEBUILD_PROJECT_PROFILE_IDS",
    "_STRICT_AWS_SECRET_PROFILE_IDS",
    "_SUPPLEMENTAL_SIGNAL_WARN",
    "_USER_RE",
    "_ZIZMOR_SEVERITY_KEYS",
    "_agentic_applicable",
    "_agentic_na",
    "_agentic_signal",
    "_ai_agent_baseline_schema",
    "_ai_agent_evidence_path",
    "_annex_iv_section",
    "_any_github_workflow_suggests_release_or_deploy",
    "_audit_log_streaming_schema",
    "_audit_stream_signal_match",
    "_aws_codebuild_project_schema",
    "_aws_codepipeline_schema",
    "_aws_provenance_artifact_schema",
    "_aws_sbom_artifact_schema",
    "_azure_branch_policies_api_support_complete",
    "_azure_branch_policies_schema",
    "_azure_governance_evidence_dict",
    "_azure_pipeline_governance_api_support_complete",
    "_azure_pipeline_governance_schema",
    "_azure_provenance_artifact_schema",
    "_azure_sbom_artifact_schema",
    "_branch_protection_evidence",
    "_branch_protection_schema",
    "_codeowners_covers_prompt_path",
    "_codeowners_file",
    "_codeowners_text",
    "_detect_sbom_format",
    "_detect_sbom_format_and_version",
    "_digest_gate_outcome",
    "_digest_invalid_not_evaluated",
    "_digest_placeholder_manual_review",
    "_disclosure_policy_schema",
    "_disclosure_sla_signal_match",
    "_environment_protection_schema",
    "_eval_sarif_adapter",
    "_evidence_is_api_backed",
    "_evidence_placeholder_outcome",
    "_exists_ci_readme",
    "_file_named_any_case",
    "_file_named_exactly",
    "_find_any_text_hint",
    "_find_dockerfiles",
    "_find_dockerfiles_capped",
    "_find_prompt_registry",
    "_find_sbom_files",
    "_github_provenance_artifact_schema",
    "_github_workflow_raw_suggests_release_or_deploy",
    "_gl_no_pipeline_response",
    "_gov_disc_013_private_reporting_signals",
    "_has_changelog",
    "_has_license",
    "_has_placeholder_security_contact",
    "_is_valid_sha256_digest",
    "_iter_ai_agent_text_files",
    "_iter_structured_workflow_uses_strings",
    "_iter_structured_workflow_uses_with_location",
    "_load_ai_agent_evidence",
    "_load_ai_system_doc",
    "_max_json_nesting_depth",
    "_mcp_applicable",
    "_mcp_na",
    "_mcp_text_signal",
    "_org_mfa_schema",
    "_parse_branch_protection_evidence",
    "_parse_evidence_date",
    "_parse_sarif_findings",
    "_parse_zizmor_severity_properties",
    "_prov_verify_lookup_order",
    "_provenance_artifact_digest_strings",
    "_publish_workflows",
    "_python_lock_or_pins",
    "_read_first_existing",
    "_AI_MODEL_ALIASES",
    "_configured_value_mentions",
    "_hint_on_a_line_that_claims_it_exists",
    "_declared_dependency_names",
    "_flatten_strings",
    "_has_content",
    "_holds_a_non_empty_file",
    "_names_mention_any",
    "_manifest_declares",
    "_raw_text_mentions",
    "_documents_section",
    "_markdown_sections",
    "_is_digest_shaped",
    "_is_real_version",
    "_is_vendored",
    "_llm_sdk_scan",
    "_parts_within_repo",
    "_read_lower",
    "_requirement_name",
    "_update_config_names",
    "_read_security",
    "_release_archival_policy_schema",
    "_release_archive_signal_match",
    "_reusable_workflow_ref_has_full_sha",
    "_reusable_workflow_uses_from_strings",
    "_rulesets_schema",
    "_runner_groups_schema",
    "_sarif_rule_scores",
    "_sarif_runs_hold_results",
    "_sbom_artifact_digest_strings",
    "_scan_for_llm_sdks",
    "_scan_gitlab_pipelines",
    "_scan_readme_for_heading",
    "_scan_readme_for_section",
    "_scan_sarif_epss_kev",
    "_secret_scanning_schema",
    "_self_hosted_workflow_paths",
    "_validate_bsi_tr_03183_v2_1",
    "_validate_json_evidence",
    "_verification_freshness_status",
    "_workflow_text",
    "_workflow_text_has_long_lived_cloud_secret",
    "annotations",
    "cast",
    "checks_as_map",
    "contextlib",
    "dataclass",
    "date",
    "datetime",
    "field",
    "has_placeholder_values",
    "importlib",
    "insights_self_attested_outcome",
    "is_placeholder_digest",
    "json",
    "load_evidence_schema",
    "load_yaml_file",
    "unchecked_workflow_paths",
    "unread_workflow_degradation",
    "re",
]
