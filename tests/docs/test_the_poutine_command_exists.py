"""The poutine command the kit teaches has to be one that poutine has.

`poutine analyze` and `poutine analyze-local` both end with "unknown command" and leave an
empty report. The command is `analyze_local`, and it takes the repository path.
"""

from __future__ import annotations

import re

import pytest

from tests.conftest import ROOT


@pytest.mark.parametrize(
    "source",
    ["docs/profiles/appsec-sast-sca.md", "src/oss_policy_kit/application/evaluators/cicd.py"],
)
def test_the_poutine_command_exists(source: str) -> None:
    text = (ROOT / source).read_text(encoding="utf-8")
    assert re.findall(r"poutine analy\S*(?: \S+)?", text) == ["poutine analyze_local ."]
