"""Shared evaluator helpers.

Holds the small set of building blocks reused across evaluator modules
(the ``evaluators`` package, ``evaluators_iac.py``,
``evaluators_fuzzing.py``, ``evaluators_containers.py`` and
``evaluators_k8s.py``).

The helpers here are intentionally narrow:

- :func:`evidence_is_api_backed` distinguishes live API-collected JSON
  from manual scaffold output (used to upgrade outcomes to PASS only when
  the evidence chain is trustworthy).
- :func:`evidence_placeholder_outcome` returns a NOT_EVALUATED outcome
  when scaffold-style placeholder tokens leak into committed evidence.
- :func:`validate_json_evidence` runs Draft202012 schema validation and
  surfaces placeholders.
- :func:`is_valid_sha256_digest` rejects empty/low-entropy/template
  digest strings before they can satisfy artifact-bound controls.
- :func:`load_packaged_schema` reads a JSON schema bundled under
  ``oss_policy_kit.data.schema``.

This module came out of the v5.6 refactor that split
``application/evaluators.py`` along category boundaries. That split
finished in ADR-026, which replaced the module with the ``evaluators``
package; the helpers keep the names they were given here, so call sites
that followed the split keep their byte-equivalent semantics.
"""

from __future__ import annotations

import importlib.resources as ir
import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from oss_policy_kit.application.evidence_placeholders import has_placeholder_values
from oss_policy_kit.application.input_limits import MAX_EVIDENCE_BYTES, bad_input_detail, oversize_reason
from oss_policy_kit.domain.models import ControlStatus, EvalOutcome

DIGEST_PLACEHOLDER_REASON = (
    "Evidence file digest fields contain template/placeholder values. Replace with real SHA256 digests "
    "from the actual release artifacts."
)

INVALID_DIGEST_REASON = (
    "Artifact digest is a placeholder or invalid SHA-256 value. Replace with the actual artifact digest."
)

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_WEAK_DIGEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(.)\1{63}$"),
    re.compile(r"^(..)\1{31}$"),
    re.compile(r"^0{64}$"),
)


def as_mapping(value: object) -> dict[str, Any]:
    """Return *value* if it is a mapping, else an empty one.

    For walking documents an adopter supplies, where every level can be the wrong type.
    ``(x or {}).get(...)`` looks like it does this and does not: ``or`` only substitutes when
    *x* is falsy, so a truthy non-mapping -- a string, a number, a list -- goes straight
    through to ``.get`` and raises ``AttributeError``. That is not an input-shaped exception,
    so the CLI boundary correctly calls it a defect in the kit and exits 3: no report written,
    and the adopter told to file a bug about their own file.

    That is the third time this class has surfaced in one release cycle. Fixing the sites the
    last round named did not stop it, because the next site was in a file nobody had listed.
    A helper that reads like the broken idiom is the point: it is what someone reaches for
    while writing the seventh one.
    """

    return value if isinstance(value, dict) else {}


def read_scanner_evidence(
    evidence: Path,
    *,
    label: str,
    regenerate_cmd: str,
    schema_prefix: str,
) -> dict[str, Any] | EvalOutcome:
    """Read one ``scan-*`` evidence file, or say why it could not be used.

    Returns the parsed object when the file carries the expected ``schema_version``,
    else the manual-review :class:`EvalOutcome` explaining what stopped it. A union
    rather than a ``(data, outcome)`` pair on purpose: with a pair, ``data`` stays
    ``dict | None`` for the type checker no matter what the caller tests, so every call
    site needs an assertion to say something the code already knows. ``isinstance``
    narrows the union exactly.

    Six evaluators had this function copied out line for line, each ending in an
    unguarded ``data.get("schema_version", "")``. A JSON root that is not an object --
    ``[]``, a string, a number, ``null`` -- reached that ``.get`` and raised
    ``AttributeError``, which is not input-shaped, so the CLI's classifier correctly
    called it a defect in the kit and exited 3. It is a defect in the kit: the evidence
    slot is one the adopter is invited to fill, plenty of scanners emit a top-level
    array, and ADR-045 says unreadable evidence becomes manual review. Exit 3 told them
    to file a bug about their own file, and no report was written at all.

    So the reader is one function now rather than six copies. Adding a seventh scanner
    gets the shape guard by construction instead of by remembering.

    The parse failure reports ``bad_input_detail(exc)`` rather than ``str(exc)``: the
    latter embeds the absolute filename, which put the adopter's home directory and
    account name into a message built to be pasted into an issue (M-002).
    """

    def _review(reason: str, remediation: str) -> EvalOutcome:
        return EvalOutcome(
            status=ControlStatus.MANUAL_REVIEW_REQUIRED,
            reason=reason,
            remediation=remediation,
            evidence_sources=[str(evidence.resolve())],
            confidence="low",
        )

    oversized = oversized_evidence_outcome(evidence, label=f"{label} evidence")
    if oversized is not None:
        return oversized
    regenerate = f"Re-run `{regenerate_cmd}` to regenerate the evidence file."
    try:
        data = json.loads(capped_evidence_text(evidence) or "null")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _review(
            f"Could not parse {label} evidence file {evidence.name}: {bad_input_detail(exc)}",
            regenerate,
        )
    if not isinstance(data, dict):
        return _review(
            f"{evidence.name} is valid JSON but its root is a {type(data).__name__}, not an object, "
            f"so no {label} posture can be read from it.",
            regenerate,
        )
    schema = str(data.get("schema_version", ""))
    if not schema.startswith(schema_prefix):
        return _review(
            f"Unexpected schema_version in {evidence.name}: {schema!r}. Expected prefix {schema_prefix!r}.",
            f"Regenerate via `{regenerate_cmd}` to align with the current contract.",
        )
    return cast(dict[str, Any], data)


def evidence_is_api_backed(data: dict[str, Any]) -> bool:
    """True when JSON was produced by ``collect-evidence`` / cloud API collection (not manual scaffold)."""

    att = str(data.get("attested_by", "")).strip().lower()
    if att in ("aws-api-collection", "azure-devops-api-collection", "github-api-collection"):
        return True
    coll = data.get("collection")
    if isinstance(coll, dict):
        if str(coll.get("evidence_collection_method", "")).strip().lower() == "live":
            return True
        if str(coll.get("mode", "")).strip().lower() == "api":
            return True
    return False


def evidence_placeholder_outcome(evidence: Path, placeholders: list[str]) -> EvalOutcome | None:
    """Return a :class:`EvalOutcome` when scaffold-style placeholders remain in evidence JSON."""

    if not placeholders:
        return None
    preview = ", ".join(placeholders[:5])
    return EvalOutcome(
        status=ControlStatus.NOT_EVALUATED,
        reason=(
            f"Evidence file {evidence.name} contains unfilled placeholder tokens ({preview}). "
            "Replace template values before relying on this control."
        ),
        remediation="Edit the evidence JSON and remove REPLACE_ME-style placeholders and template dates.",
        evidence_sources=[str(evidence.resolve())],
        confidence="low",
        operational_warnings=(f"Evidence {evidence.name}: placeholder tokens ({preview}).",),
    )


def capped_evidence_text(path: Path, *, label: str = "Evidence", limit: int = MAX_EVIDENCE_BYTES) -> str:
    """JSON evidence text, refused past *limit* bytes. OSError still propagates.

    A SARIF file takes ``MAX_SARIF_BYTES``; everything else keeps the default.

    These files live under ``.oss-policy-kit/evidence/`` inside the repository being audited, so
    the repository writes them. ``validate_json_evidence`` has capped its own path since it was
    written; the readers that bypass it did not, which is the gap this closes.

    ``utf-8-sig`` is kept exactly: these are JSON documents and a BOM is legal in front of one.
    """

    if oversize_reason(path, limit, label=label) is not None:
        return ""
    return path.read_text(encoding="utf-8-sig")


def oversized_evidence_outcome(
    path: Path, *, label: str = "Evidence", limit: int = MAX_EVIDENCE_BYTES
) -> EvalOutcome | None:
    """The outcome that names the size of a file past *limit* bytes, or None below it.

    ``capped_evidence_text`` reads such a file as empty, and a reader that parses the result
    describes an empty document instead: "missing required fields", "unparseable", "no evidence".
    That sends the operator to repair a file that may be valid.
    """

    oversize = oversize_reason(path, limit, label=label)
    if oversize is None:
        return None
    return EvalOutcome(
        status=ControlStatus.MANUAL_REVIEW_REQUIRED,
        reason=oversize,
        remediation=f"Keep {path.name} under the {limit // (1024 * 1024)} MiB limit and evaluate again.",
        evidence_sources=[str(path.resolve())],
        confidence="low",
    )


def validate_json_evidence(
    evidence: Path,
    *,
    schema_loader: Callable[[], dict[str, Any]],
    evidence_name: str,
) -> tuple[dict[str, Any] | None, str | None, list[str]]:
    """Validate *evidence* JSON against a Draft202012 schema. Returns ``(data, error, placeholders)``."""

    oversize = oversize_reason(evidence, MAX_EVIDENCE_BYTES, label=f"{evidence_name} evidence")
    if oversize is not None:
        return None, oversize, []
    try:
        data = json.loads(capped_evidence_text(evidence) or "null")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        # M-002: this string is returned verbatim as the ``reason`` of eval_org_mfa_001 and
        # every other control routed through here, and ``str(OSError)`` appends the resolved
        # filename it was handed -- so ``{exc}`` published the adopter's home directory and OS
        # account name. ``bad_input_detail`` says the same thing without naming where the file
        # lives; the caller already identifies it by *evidence_name*.
        return None, f"{evidence_name} evidence is unreadable or invalid JSON: {bad_input_detail(exc)}.", []
    if not isinstance(data, dict):
        return None, f"{evidence_name} evidence root must be a JSON object.", []
    try:
        Draft202012Validator(schema_loader()).validate(data)
    except ValidationError as exc:
        loc = "/".join(str(p) for p in exc.absolute_path) if exc.absolute_path else "root"
        return None, f"{evidence_name} evidence does not match schema: {exc.message} (at {loc})", []
    return data, None, has_placeholder_values(data)


def is_valid_sha256_digest(value: object) -> bool:
    """Return True only when *value* is a plausible, non-placeholder SHA-256 hex digest.

    A digest is rejected when any of the following is true:

    - value is not a string
    - value is not 64 lowercase hexadecimal characters
    - value matches a low-entropy placeholder pattern (``0..0``, ``aa..aa``, ``ab ab ...``)
    """

    if not isinstance(value, str):
        return False
    normalized = value.strip().lower()
    if not _SHA256_PATTERN.match(normalized):
        return False
    return not any(pat.match(normalized) for pat in _WEAK_DIGEST_PATTERNS)


def load_packaged_schema(filename: str) -> dict[str, Any]:
    """Load a JSON schema from ``oss_policy_kit.data.schema``."""

    raw = ir.files("oss_policy_kit.data.schema").joinpath(filename).read_bytes()
    return cast(dict[str, Any], json.loads(raw))


#: `Containerfile` is the OCI-neutral spelling Podman and Buildah write by default, and the
#: control catalogue already declares `**/Containerfile` as an applicability trigger. Discovery
#: did not look for it, so ten controls answered "No Dockerfile detected" at confidence high
#: about a repository whose only build file was one, and the gate went green over an unpinned
#: base image.
_DOCKERFILE_NAME_RE = re.compile(
    r"^(?:[Dd]ocker|[Cc]ontainer)file(?:[.\-][\w.\-]+)?$|^[\w.\-]+\.(?:[Dd]ocker|[Cc]ontainer)file$"
)
_DOCKERFILE_NON_DOCKER_EXTS = frozenset(
    {
        "bak",
        "disabled",
        "example",
        "json",
        "log",
        "md",
        "rst",
        "sample",
        "swp",
        "template",
        "tmp",
        "tpl",
        "txt",
        "yaml",
        "yml",
    }
)


def _looks_like_dockerfile(name: str) -> bool:
    """Return True when *name* matches a container build file we should evaluate.

    Accepts ``Dockerfile``, ``dockerfile``, ``Dockerfile.<suffix>``,
    ``Dockerfile-<suffix>``, ``<name>.Dockerfile``, ``<name>.dockerfile``, and every one of
    those spelled ``Containerfile`` instead
    while excluding obvious docs/lockfile siblings such as ``Dockerfile.md``
    or ``Dockerfile.example`` to avoid false negatives caused by parsing
    non-Docker content.
    """

    if not _DOCKERFILE_NAME_RE.match(name):
        return False
    if "." in name:
        tail = name.rsplit(".", 1)[1].lower()
        if tail in _DOCKERFILE_NON_DOCKER_EXTS:
            return False
    return True


def strip_yaml_comments(text: str) -> str:
    """Blank out YAML comments, keeping every line and column position.

    For the checks that still scan CI files as TEXT. Structure is always the better answer
    and is used where it exists, but some signals genuinely live inside ``script:`` and
    ``run:`` bodies -- shell text that no YAML parser will break down for us. Those scans
    must at least not read the parts of the file that do not execute.

    A comment cannot change what a pipeline DOES, so a comment must not change a verdict.
    Derived sweeping found this deciding verdicts on five platforms at once: GitHub, GitLab,
    Azure Pipelines, AWS buildspec and Dockerfile. Two of them granted credit -- a PASS for a
    protection that existed only in prose.

    ``#`` only starts a comment when it is at the start of a line or preceded by whitespace,
    and never inside a quoted scalar; ``image: alpine#3.19`` and ``run: echo "a # b"`` are
    both left alone. Comment bodies are replaced with spaces rather than removed so that any
    line and column an evaluator reports still points where it did.
    """

    out: list[str] = []
    for line in text.splitlines(keepends=True):
        quote: str | None = None
        cut: int | None = None
        for i, ch in enumerate(line):
            if quote is not None:
                if ch == quote:
                    quote = None
                continue
            if ch in "\"'":
                quote = ch
                continue
            if ch == "#" and (i == 0 or line[i - 1] in " \t"):
                cut = i
                break
        if cut is None:
            out.append(line)
            continue
        tail = line[cut:]
        # `\r\n` first: it also ends with `\n`, and testing the other way round eats the `\r`.
        newline = ""
        if tail.endswith("\r\n"):
            newline = "\r\n"
        elif tail.endswith("\n"):
            newline = "\n"
        out.append(line[:cut] + " " * (len(tail) - len(newline)) + newline)
    return "".join(out)


def strip_dockerfile_comments(text: str) -> str:
    """Drop full-line ``#`` comments from a Dockerfile.

    Dockerfile comments are line-only — Docker treats ``#`` in the middle of a
    RUN argument as a literal character — so removing lines whose first
    non-whitespace char is ``#`` is safe and avoids regex matches against
    documentation-style notes such as ``# uses --no-install-recommends``.
    Used by evaluators that pattern-match against RUN content to prevent
    false-positive PASS or false-positive FAIL outcomes.
    """

    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


#: How many Dockerfiles a single evaluation reads. The walk that finds them is already
#: exhaustive, so this bounds reads, not discovery.
DOCKERFILE_SCAN_LIMIT = 20


def find_dockerfiles(repo: Path, *, limit: int = DOCKERFILE_SCAN_LIMIT) -> list[Path]:
    """Return up to *limit* Dockerfile candidates under *repo*.

    Covers canonical and variant naming patterns (``Dockerfile``,
    ``Dockerfile.dev``, ``Dockerfile-prod``, ``app.Dockerfile``) and
    deduplicates by ``Path.resolve()`` so case-insensitive filesystems
    (Windows, macOS) do not count the same file twice.
    """

    return find_dockerfiles_capped(repo, limit=limit)[0]


def find_dockerfiles_capped(repo: Path, *, limit: int = DOCKERFILE_SCAN_LIMIT) -> tuple[list[Path], bool]:
    """As :func:`find_dockerfiles`, plus whether *limit* stopped the search early.

    A caller that makes a claim about every Dockerfile in the repository needs to know when
    the list it was handed is not every Dockerfile. CONT-IMAGE-001 answered "all base images
    are digest-pinned" over the first 20 of 26, and the 26th was the unpinned one.

    Costs one extra step of the generator, which is one ``is_file()`` at most.
    """

    results: list[Path] = []
    for candidate in _iter_accepted_dockerfiles(repo):
        if len(results) >= limit:
            return results, True
        results.append(candidate)
    return results, False


def _iter_accepted_dockerfiles(repo: Path) -> Iterator[Path]:
    """Yield distinct, real Dockerfile candidates across the supported naming patterns."""

    seen: set[Path] = set()
    try:
        for pattern in (
            "Dockerfile*",
            "dockerfile*",
            "*.Dockerfile",
            "*.dockerfile",
            "Containerfile*",
            "containerfile*",
            "*.Containerfile",
            "*.containerfile",
        ):
            for candidate in sorted(repo.rglob(pattern)):
                if _accept_dockerfile_candidate(candidate, seen):
                    yield candidate
    except OSError:
        return


def _accept_dockerfile_candidate(candidate: Path, seen: set[Path]) -> bool:
    """True (and records the resolved path) when ``candidate`` is a new, real Dockerfile."""

    if not candidate.is_file() or not _looks_like_dockerfile(candidate.name):
        return False
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    if resolved in seen:
        return False
    seen.add(resolved)
    return True
