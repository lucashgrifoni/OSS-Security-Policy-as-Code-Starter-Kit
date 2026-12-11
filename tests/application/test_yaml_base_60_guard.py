"""A YAML base-60 number long enough to be an attack is refused, wherever the kit reads YAML.

PyYAML builds a base-60 integer in time quadratic in its ':' groups, in ``safe_load`` too
(SNYK-PYTHON-PYYAML-23352466, CVE-2026-142207), and overflows on a long base-60 float with
an ``OverflowError`` that ``BAD_INPUT_ERRORS`` does not catch.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

# Only entry points that exist before the guard are imported here, so that on the parent
# commit the proofs below fail on their security assertion rather than on an import.
from oss_policy_kit.infrastructure.iac.cfn.scanner import _CfnSafeLoader
from oss_policy_kit.infrastructure.yaml_io import load_yaml_file

SRC = Path(__file__).resolve().parents[2] / "src"
LONG_INT = "x: " + ":".join(["59"] * 50_000) + "\n"
LONG_FLOAT = "x: " + ":".join(["59"] * 400) + ".5\n"


@pytest.mark.parametrize("text", [LONG_INT, LONG_FLOAT], ids=["integer", "float"])
def test_a_long_base_60_number_is_a_yaml_error(text: str) -> None:
    from oss_policy_kit.application.input_limits import safe_load, safe_load_all

    with pytest.raises(yaml.YAMLError, match="too many ':' groups"):
        safe_load(text)
    with pytest.raises(yaml.YAMLError, match="too many ':' groups"):
        list(safe_load_all(text))


def test_the_refusal_is_a_bad_input_error_every_caller_already_handles() -> None:
    from oss_policy_kit.application.input_limits import BAD_INPUT_ERRORS, safe_load

    with pytest.raises(BAD_INPUT_ERRORS):
        safe_load(LONG_FLOAT)


def test_a_short_base_60_number_still_loads() -> None:
    from oss_policy_kit.application.input_limits import safe_load

    assert safe_load("a: 1:30:00\nb: 1:30:00.5\nc: 42\n") == {"a": 5400, "b": 5400.5, "c": 42}


@pytest.mark.parametrize("text", [LONG_INT, LONG_FLOAT], ids=["integer", "float"])
def test_the_ci_config_funnel_refuses_it(tmp_path: Path, text: str) -> None:
    path = tmp_path / "ci.yml"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(yaml.YAMLError, match="too many ':' groups"):
        load_yaml_file(path)


def test_the_cloudformation_loader_refuses_it() -> None:
    loader = _CfnSafeLoader(LONG_INT)
    try:
        with pytest.raises(yaml.YAMLError, match="too many ':' groups"):
            loader.get_single_data()
    finally:
        loader.dispose()


def test_no_module_parses_yaml_around_the_guarded_loader() -> None:
    """A new ``yaml.safe_load`` in ``src/`` would read untrusted YAML without the guard."""

    direct = re.compile(r"\byaml\.(safe_load|safe_load_all|full_load|full_load_all|load|load_all)\(")
    offenders = [
        f"{path.relative_to(SRC)}:{number}"
        for path in SRC.rglob("*.py")
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if direct.search(line) and "Loader=_CfnSafeLoader" not in line
    ]

    assert offenders == []
