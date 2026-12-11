"""Defensive reading of user-controlled SARIF / evidence / scorecard / waiver / config input.

Two related jobs live here. The size caps below are the local CI denial-of-service
hardening described next. On top of them, :data:`BAD_INPUT_ERRORS`,
:func:`bad_input_detail` and :func:`load_capped_document` are the single shared
answer to "what can an ordinary bad file throw, and how do we say so" — so a hostile
document (nested past the parser stack, an integer literal past CPython's
4300-digit conversion limit, permission denied, wrong encoding) is a usage error
with exit 2, never the exit 3 the contract reserves for a defect in the kit.

Local CI denial-of-service hardening (backlog: v6 input size limits). Several
loaders read an entire user-controlled file before parsing; an oversized file in
an adopter repository can inflate memory use or slow CI. Impact is local to the
evaluator/CLI process (not RCE), so the response is a clear refusal:

- Evaluator paths return ``(None, reason, ...)`` so the control degrades to
  ``manual-review-required`` / ``not-evaluated`` instead of crashing.
- CLI paths raise :class:`InvalidInputError` (exit 2) via ``read_text_capped``.

Defaults are deliberately generous (real SARIF can be large; evidence files are
small attestations). There is no override flag yet — add one only when a concrete
adopter use case appears (per the backlog acceptance criteria).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import yaml

from oss_policy_kit.domain.errors import InvalidInputError

#: Evidence/scorecard/waiver JSON or YAML — small attestations.
MAX_EVIDENCE_BYTES = 5 * 1024 * 1024  # 5 MiB
#: SARIF documents (scanner output) — can be larger than evidence files.
MAX_SARIF_BYTES = 20 * 1024 * 1024  # 20 MiB
#: ``oss-policy-kit.yaml`` — a handful of scalar fields; nothing legitimate is large.
MAX_CONFIG_BYTES = 1 * 1024 * 1024  # 1 MiB
#: A CI configuration file read out of the repository being audited: a workflow, a
#: ``.gitlab-ci.yml``, an Azure pipeline, a buildspec, a CodePipeline export.
#:
#: Same ceiling as :data:`MAX_CONFIG_BYTES` and a different reason for it. That one bounds
#: a file the operator wrote; this one bounds a file the audited repository wrote, which is
#: the input this product exists to read and the one an attacker controls when the kit runs
#: in CI against a fork. Nothing bounded it: the expansion guard in ``load_yaml_file`` runs
#: after the parse it is meant to survive, and the raw text scan ahead of it read the file
#: whole, so a workflow committed to a fork decided how long the audit of that fork ran.
#:
#: This comment used to say the cost was linear, and the ceiling below was sized from that.
#: It was wrong: three measurements on ONE shape of input -- workflow steps with text on
#: every line -- generalised to a cost model that does not hold. On blank-line-heavy input
#: the cost was QUADRATIC. Five line-anchored patterns began with ``^\s*``, and ``\s``
#: matches a newline, so under ``re.MULTILINE`` each of N line starts re-scanned the
#: whitespace of every line before it. Measured at 256 KiB of blank lines: 599 seconds,
#: where the linear model predicted 0.75. A file well under this ceiling cost minutes.
#:
#: Those five patterns now use ``[^\S\n]`` and measure x2.00 per doubling of lines.
#:
#: This comment then said a 900 KiB workflow evaluates in 1.6-3.2 s WHATEVER ITS SHAPE, and
#: that was the same mistake again, one paragraph after diagnosing it: a measurement of the
#: five patterns that had been fixed, generalised to a claim about the whole scan. Two more
#: quadratic sites were live while that sentence was on disk. End-user validation measured
#: 245 s of CPU on a 512 KiB file, against a sentence promising seconds -- wrong by roughly
#: seventy-fold, in the direction that reassures.
#:
#: The two survivors were the ``release:`` key test in ``evaluators/_shared.py`` (7.16 s for
#: a single search over 64000 blank lines, x3.98 per doubling) and the eight ``uses:``
#: detectors in ``infrastructure/workflow_parser.py`` (0.59 s per search at 64000 chars,
#: x7.03 at worst). Both are bounded now, and both carry their measurement beside them.
#:
#: What can honestly be said, and no more: the patterns that have been MEASURED are linear,
#: and each records its numbers at its own site. The package has not been proved linear as a
#: whole, and two sweeps that concluded it was had blind spots -- one filtered on the
#: MULTILINE flag, one looked only at module-level literals. The guard in
#: ``tests/infrastructure/test_a_line_anchored_pattern_does_not_cross_lines.py`` now covers
#: both shapes, and is the thing to extend rather than this sentence.
#:
#: This ceiling is a backstop against a genuinely enormous file, not the thing holding a
#: quadratic scan in check -- which is the job it could not do, because quadratic cost
#: arrives long before the cap. It also does not bound every reader: several read a repo
#: file without consulting it at all, which is tracked separately and is not fixed here.
#:
#: The largest CI file in this repository is 34 KiB. The ceiling is thirty times that, so
#: it refuses a weapon and not a repository.
MAX_CI_CONFIG_BYTES = 1 * 1024 * 1024  # 1 MiB

#: Bracket-nesting depth allowed in any user-controlled document. Real evidence, config
#: and scanner output sit under ten levels; 200 is generous enough that no honest file
#: is refused.
#:
#: Catching ``RecursionError`` is not sufficient on its own, and the difference is not
#: theoretical: CPython 3.12 separates the Python recursion limit from the C stack guard,
#: so the C JSON scanner blows its stack around 3000 levels on Windows' 1 MB stack and
#: parses the same document happily on Linux' 8 MB one. A guard that only fires on one
#: platform is not a guard -- an adopter on Linux got no refusal at all. PyYAML's composer
#: is pure Python and does hit the limit identically everywhere, which is why only the
#: JSON path diverged.
#:
#: Block-style YAML used to be left to that ``RecursionError``, on the grounds that its depth
#: is expressed by indentation rather than brackets and so cannot be counted here. That was
#: wrong twice over. A bracket scan reports depth 1 for a 500-level block document, so the
#: budget below never applied to it; and ``RecursionError`` is not a backstop, because
#: whether it fires depends on ``sys.getrecursionlimit()`` -- global state any library may
#: raise. Measured on a 500-level block document:
#:
#:     limit 1000, the default      RecursionError, refused
#:     limit 1500 and above         accepted, no refusal at all
#:
#: ``hypothesis`` raises the limit on import, which made the regression test for this pass
#: alone and fail in a full suite run. The flaky test was the symptom; the defect was that an
#: adopter raising the limit lost the guard. :func:`max_block_nesting_depth` measures the
#: document rather than the interpreter, and :func:`too_deep_reason` takes the larger of the
#: two measurements.
MAX_JSON_DEPTH = 200

#: Nodes a user-controlled document may expand to once YAML aliases are resolved.
#:
#: The two limits above measure the document as WRITTEN -- bytes on disk, and bracket nesting.
#: A YAML alias bomb is invisible to both by construction: it is a few hundred bytes and its
#: bracket depth is one. What makes it expensive is that PyYAML resolves an alias to the *same
#: object*, so a document that reads as a tree is really a DAG, and any walker without a notion
#: of node identity re-descends every shared node once per path that reaches it.
#:
#: Measured on this tree at fan-out 8, a 315-byte file expanded to 2.1M nodes and cost the
#: GitLab parser 1.0s; 357 bytes cost 11.1s; 399 bytes did not finish inside a 20s cap. The
#: parse stayed flat at ~0.02s throughout, which is what places the cost in the traversal
#: rather than in PyYAML.
#:
#: One million is deliberately far above anything honest. The largest YAML this project ships
#: is the 226-control catalogue at ~57 KB, which expands to about 3.7k nodes -- roughly 270
#: times under this limit -- and the median YAML file in the repository is 31 nodes.
MAX_EXPANDED_NODES = 1_000_000


def expanded_node_count(node: Any, *, cap: int = MAX_EXPANDED_NODES) -> int:
    """Nodes reachable from *node* with aliases expanded, saturating just past *cap*.

    Sizes are memoised per object, so the count itself costs one visit per *distinct* node and
    stays proportional to the file rather than to what it expands to -- counting a bomb is
    cheap even though walking it is not. Memoising the size is not the same as skipping a
    repeat: a shared child is charged to every parent that references it, which is the whole
    point. Were it charged once, an alias would be free and this would measure nothing.

    A YAML document can legitimately be cyclic (``x: &a [*a]`` loads without complaint), so a
    node already on the current path is charged as a leaf. That keeps a cycle finite here and
    leaves it to be refused by the cap, rather than turning into a stack overflow inside a
    guard whose job is to prevent exactly that class of failure.
    """

    memo: dict[int, int] = {}
    on_path: set[int] = set()

    def size(value: Any) -> int:
        if not isinstance(value, (dict, list)):
            return 1
        key = id(value)
        if key in memo:
            return memo[key]
        if key in on_path:
            return 1
        on_path.add(key)
        if isinstance(value, dict):
            total = 1 + len(value) + sum(size(v) for v in value.values())
        else:
            total = 1 + sum(size(v) for v in value)
        on_path.discard(key)
        memo[key] = min(total, cap + 1)
        return memo[key]

    return size(node)


def overexpanded_reason(node: Any, *, label: str, cap: int = MAX_EXPANDED_NODES) -> str | None:
    """Return a refusal message when *node* expands past *cap*, else ``None``."""

    if expanded_node_count(node, cap=cap) <= cap:
        return None
    return (
        f"{label} expands to more than {cap} nodes once its YAML aliases are resolved; "
        "refusing to walk it to avoid local CI time/memory exhaustion. "
        "Reduce the anchor/alias nesting in the file."
    )


def _advance_json_string(ch: str, escaped: bool) -> tuple[bool, bool]:
    """Step the in-string scanner; return ``(still_in_string, escaped_next)``."""

    if escaped:
        return True, False
    if ch == "\\":
        return True, True
    if ch == '"':
        return False, False
    return True, False


def max_json_nesting_depth(raw: str) -> int:
    """Max bracket-nesting depth of *raw*, ignoring brackets inside string literals."""

    depth = 0
    max_depth = 0
    in_string = False
    escaped = False
    for ch in raw:
        if in_string:
            in_string, escaped = _advance_json_string(ch, escaped)
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch in "}]":
            depth -= 1
    return max_depth


#: A line opening a block scalar: everything indented under it is text, not structure.
#: Bounded rather than open-ended because this runs over target-controlled documents.
_BLOCK_SCALAR_HEADER = re.compile(r"[|>][0-9]{0,3}[+-]?$")


def max_block_nesting_depth(raw: str) -> int:
    """Max indentation-nesting depth of *raw*, for structure written without brackets.

    YAML expresses nesting by indentation, so :func:`max_json_nesting_depth` reports 1 for a
    document 500 levels deep and the budget never reached it. This walks a stack of
    indentation columns instead: a line indented further than the line above opens a level,
    and a line indented the same or less closes every level at or beyond its own column.

    Two kinds of line are not structure and are skipped, because counting them would refuse
    honest documents:

    * blank lines and full-line comments;
    * everything indented under a block scalar header such as ``script: |``, which is text
      that may legitimately carry any indentation at all.

    The deepest YAML or JSON file in this repository measures 9 against a budget of 200, so
    the headroom is three orders of magnitude wider than anything real. Tabs are not
    considered: YAML forbids them as indentation, and a document using them fails to parse
    for that reason before depth matters.
    """

    columns: list[int] = []
    deepest = 0
    scalar_column: int | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if scalar_column is not None:
            if not stripped or indent > scalar_column:
                continue
            scalar_column = None
        if not stripped or stripped.startswith("#"):
            continue
        while columns and columns[-1] >= indent:
            columns.pop()
        columns.append(indent)
        deepest = max(deepest, len(columns))
        if _BLOCK_SCALAR_HEADER.search(stripped):
            scalar_column = indent
    return deepest


def too_deep_reason(raw: str, *, label: str, max_depth: int = MAX_JSON_DEPTH) -> str | None:
    """Return a refusal message when *raw* nests past *max_depth*, else ``None``.

    The larger of the two measurements decides, because a document may be nested either way
    and the budget is about how deep it is, not about which syntax expressed it.
    """

    if max(max_json_nesting_depth(raw), max_block_nesting_depth(raw)) <= max_depth:
        return None
    # Deliberately the same "nested too deeply" wording ``bad_input_detail`` produces for
    # RecursionError: which layer catches the document is an implementation detail, and an
    # adopter should read one explanation for one problem.
    return f"{label} is nested too deeply to parse safely (more than {max_depth} levels)."


def _file_size(path: Path) -> int | None:
    """Return file size in bytes, or None when it cannot be stat-ed."""
    try:
        return path.stat().st_size
    except OSError:
        return None


def oversize_reason(path: Path, max_bytes: int, *, label: str) -> str | None:
    """Return a human-readable refusal message if *path* exceeds *max_bytes*, else None.

    No file content is read. Use this at evaluator boundaries that must not raise.
    """
    size = _file_size(path)
    if size is None or size <= max_bytes:
        return None
    return (
        f"{label} file '{path.name}' is {size} bytes, exceeding the "
        f"{max_bytes}-byte limit; refusing to read it to avoid local CI "
        "memory/time exhaustion. Reduce the file or split the input."
    )


#: Measured on Windows 11, not read out of documentation. A directory whose full path
#: reaches 248 characters is refused, and Windows answers with one of two codes. From 248
#: it is ERROR_FILENAME_EXCED_RANGE, whose message already says the name is too long. From
#: 260, when a long final component is what pushes it over, it is ERROR_PATH_NOT_FOUND,
#: whose message says the path was not found and so names the wrong cause. Only the second
#: one leaves the reader without the fact they need. Enabling long-path support raises the
#: ceiling and is off by default on Windows.
WINDOWS_LONG_PATH_FLOOR = 248

#: The codes Windows uses to refuse a long path while naming something else as the cause.
#: 3 is ERROR_PATH_NOT_FOUND, "the system cannot find the path specified", measured on
#: Windows 11. 123 is ERROR_INVALID_NAME, "the filename, directory name, or volume label
#: syntax is incorrect", measured on the CI runner refusing the same shape. Both are also
#: what a genuinely missing parent and a genuinely malformed name look like, which is why
#: the clause below says "may be" instead of asserting the length is the cause.
#:
#: 206, ERROR_FILENAME_EXCED_RANGE, is deliberately absent: its own text already says the
#: name is too long, so a clause repeating that in other words is noise.
_MISLEADING_REFUSAL_CODES = frozenset({3, 123})


def long_path_note(path: str | Path, *, winerror: int | None) -> str:
    """A clause naming the path's length, for the one write failure that misreports itself.

    Returns `""` for everything else: a different error code, a path short enough that
    length cannot be the reason, and every platform other than Windows, where `OSError`
    carries no `winerror` and the caller passes `None`.

    It appends to the operating system's own message instead of replacing it, and it
    hedges, because each of these codes is also what a genuinely missing parent or a
    genuinely malformed name looks like, and asserting the wrong cause is the defect
    being fixed here. The length is the
    one fact the message was missing, so the length is all this adds -- never the path
    itself, which would leak the absolute path the caller is careful not to print (M-002).
    """

    if winerror not in _MISLEADING_REFUSAL_CODES:
        return ""
    length = len(str(path))
    if length < WINDOWS_LONG_PATH_FLOOR:
        return ""
    return (
        f" The path is {length} characters, and Windows refuses paths from "
        f"{WINDOWS_LONG_PATH_FLOOR} characters unless long-path support is enabled, so the "
        "length may be the reason."
    )


def read_text_capped(
    path: Path,
    max_bytes: int,
    *,
    label: str,
    encoding: str = "utf-8-sig",
    errors: str = "strict",
) -> str:
    """Read *path* as text, but refuse files larger than *max_bytes*.

    Raises :class:`InvalidInputError` (CLI exit 2) when the file is oversized.
    """
    reason = oversize_reason(path, max_bytes, label=label)
    if reason is not None:
        raise InvalidInputError(reason)
    return path.read_text(encoding=encoding, errors=errors)


#: ``:`` separators at which a YAML 1.1 base-60 number is refused. ``1:30:00`` has two.
#: PyYAML builds a base-60 integer in time quadratic in its groups, in ``safe_load`` too
#: (SNYK-PYTHON-PYYAML-23352466, CVE-2026-142207, no fixed release yet): about 50 seconds
#: for a 1 MiB config and 20 minutes for a 5 MiB evidence file of ``59:59:...``. A base-60
#: float of a few hundred groups instead overflows inside PyYAML and raises
#: ``OverflowError``, which no entry in ``BAD_INPUT_ERRORS`` catches.
MAX_BASE_60_SEPARATORS = 10


class KitSafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that refuses a base-60 number long enough to be an attack.

    Every YAML document the kit reads goes through this loader, through :func:`safe_load`,
    :func:`safe_load_all`, or a subclass such as the CloudFormation loader; a test keeps
    ``yaml.safe_load`` out of ``src/``. The refusal is a ``yaml.YAMLError``, so it reaches
    each caller's existing "could not be read" path.
    """


def _refuse_long_base_60(node: yaml.ScalarNode, kind: str) -> None:
    if isinstance(node.value, str) and node.value.count(":") >= MAX_BASE_60_SEPARATORS:
        raise yaml.constructor.ConstructorError(
            None, None, f"a YAML base-60 {kind} has too many ':' groups", node.start_mark
        )


def _construct_int(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> Any:
    _refuse_long_base_60(node, "integer")
    return yaml.SafeLoader.construct_yaml_int(loader, node)


def _construct_float(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> Any:
    _refuse_long_base_60(node, "float")
    return yaml.SafeLoader.construct_yaml_float(loader, node)


KitSafeLoader.add_constructor("tag:yaml.org,2002:int", _construct_int)
KitSafeLoader.add_constructor("tag:yaml.org,2002:float", _construct_float)


def safe_load(text: str) -> Any:
    """``yaml.safe_load`` through :class:`KitSafeLoader`, by the same steps PyYAML uses."""

    loader = KitSafeLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def safe_load_all(text: str) -> Iterator[Any]:
    """``yaml.safe_load_all`` through :class:`KitSafeLoader`, by the same steps PyYAML uses."""

    loader = KitSafeLoader(text)
    try:
        while loader.check_data():  # type: ignore[no-untyped-call]  # untyped in types-PyYAML
            yield loader.get_data()
    finally:
        loader.dispose()


#: Every failure an ordinary bad input file can raise while being read and parsed.
#: ``OSError`` is missing / permission-denied / is-a-directory; ``ValueError`` covers
#: ``json.JSONDecodeError``, ``UnicodeDecodeError``, and CPython's 4300-digit integer
#: string-conversion limit; ``yaml.YAMLError`` is malformed YAML; ``RecursionError``
#: is a document nested deeper than the parser's stack — it derives from
#: ``RuntimeError``, so none of the others catch it, which is exactly how it kept
#: escaping as an exit-3 "unexpected internal error". None of these is a defect in
#: the kit, so none of them may reach the CLI's last-resort handler.
BAD_INPUT_ERRORS: tuple[type[Exception], ...] = (OSError, ValueError, yaml.YAMLError, RecursionError)

#: Substring of CPython's ``int(str)`` limit message (``ValueError``), used only to
#: replace the interpreter-internal "use sys.set_int_max_str_digits()" advice with
#: something an adopter can act on.
_INT_LIMIT_MARKER = "integer string conversion"


def bad_input_detail(exc: BaseException) -> str:
    """Return the "why" clause for a read/parse failure, in words an adopter can act on.

    Never embeds a path: ``str(OSError)`` and the ``OSError`` repr both carry the
    absolute filename, which would leak the cwd / home directory / OS username
    (M-002). The integer-limit case also drops CPython's
    ``use sys.set_int_max_str_digits()`` advice, which is about the interpreter, not
    about the file the user has to fix.
    """

    if isinstance(exc, RecursionError):
        return "it is nested too deeply to parse safely"
    if isinstance(exc, UnicodeDecodeError):
        return f"it is not valid UTF-8 text ({exc.reason})"
    if isinstance(exc, OSError):
        return f"it could not be read ({exc.strerror or 'unreadable'})"
    if isinstance(exc, yaml.YAMLError):
        return f"it is invalid YAML ({exc})"
    if _INT_LIMIT_MARKER in str(exc):
        return "it contains a number longer than the 4300 digits Python will convert"
    return f"it could not be parsed ({exc})"


def is_bad_input(exc: BaseException) -> bool:
    """True when *exc* describes input we could not read, not a defect in the kit.

    This is the classifier the CLI's last-resort handlers use, and it exists because
    guarding read sites one at a time does not converge. An AST sweep of ``src/`` found
    **128** parses of repository-controlled input, 76 of them inside no ``try`` at all,
    across evaluators, scanners and parsers. Three separate releases "fixed" this class
    by walking a list of sites, and each time a site was missed -- most recently the
    evaluators' own evidence reader, which turned a 1 KB file inside a scanned repository
    into an exit 3.

    So the guarantee moves to the boundary, where it holds no matter how many sites
    exist. Per-site handling still matters -- it is what lets ONE unreadable file degrade
    ONE control instead of ending the run -- but it is no longer what stands between an
    adopter and a crash.

    Deliberately narrower than :data:`BAD_INPUT_ERRORS`. Every type below is a statement
    about the input:

    - ``OSError`` -- a filesystem condition (missing, a directory, permission denied,
      no space). Never a logic error.
    - ``RecursionError`` -- a document nested past the parser's stack.
    - ``UnicodeDecodeError`` -- bytes that are not the declared encoding.
    - ``yaml.YAMLError`` -- malformed YAML.
    - CPython's 4300-digit integer-conversion ``ValueError``, identified by its message.

    A bare ``ValueError`` is NOT included. ``BAD_INPUT_ERRORS`` catches it at reader
    boundaries where the surrounding code proves the value came from a file, but here
    there is no such proof, and swallowing it would relabel a genuine defect as the
    adopter's fault -- the opposite of what exit 3 is for.
    """

    if isinstance(exc, OSError | RecursionError | UnicodeDecodeError | yaml.YAMLError):
        return True
    return isinstance(exc, ValueError) and _INT_LIMIT_MARKER in str(exc)


def bad_input_reason(exc: BaseException, *, label: str, name: str) -> str:
    """Return a full user-safe explanation of why reading *name* failed.

    *name* must be a bare file name, for the same M-002 reason as
    :func:`bad_input_detail`.
    """

    return f"{label} '{name}' was rejected: {bad_input_detail(exc)}."


def path_free_error_text(exc: BaseException) -> str:
    """Return ``str(exc)`` for a failure the output records, without the path it opened.

    ``str(OSError)`` ends with the filename the caller opened, and these callers open paths
    under the resolved repository root. So a file the kit could not read put the auditor's
    home directory and OS username into shareable output (M-002). Measured on 10.0.26: the
    evaluation report (GitLab CI, composite actions, CodePipeline exports), the IaC and
    Kubernetes evidence files, and findings/1.0. Every other exception keeps its own words,
    because a YAML error's line and column are what the adopter needs to fix the file.
    """

    return bad_input_detail(exc) if isinstance(exc, OSError) else str(exc)


def load_capped_document(
    path: Path,
    max_bytes: int,
    *,
    label: str,
    parser: Callable[[str], Any] = safe_load,
    encoding: str = "utf-8-sig",
) -> Any:
    """Size-cap, read, and parse *path*, mapping every bad-input failure to exit 2.

    The one defensive read for user-controlled documents: oversize, unreadable,
    permission-denied, wrongly-encoded, unparseable, too-deeply-nested, and
    over-long-integer inputs all raise :class:`InvalidInputError`. A loader that
    routes its reads through here cannot emit exit 3 for ordinary bad input.
    """

    reason = oversize_reason(path, max_bytes, label=label)
    if reason is not None:
        raise InvalidInputError(reason)
    try:
        text = path.read_text(encoding=encoding)
    except BAD_INPUT_ERRORS as exc:
        raise InvalidInputError(bad_input_reason(exc, label=label, name=path.name)) from exc
    too_deep = too_deep_reason(text, label=f"{label} '{path.name}'")
    if too_deep is not None:
        raise InvalidInputError(too_deep)
    try:
        document = parser(text)
    except BAD_INPUT_ERRORS as exc:
        raise InvalidInputError(bad_input_reason(exc, label=label, name=path.name)) from exc
    # Checked after parsing, not before: expansion is a property of the object graph, and the
    # size and depth guards above both measure the text, where an alias bomb is invisible.
    overexpanded = overexpanded_reason(document, label=f"{label} '{path.name}'")
    if overexpanded is not None:
        raise InvalidInputError(overexpanded)
    return document
