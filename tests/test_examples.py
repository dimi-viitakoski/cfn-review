"""The example workflow stays valid when the tool changes."""

import re
from pathlib import Path
from typing import Any

import yaml

from cfn_review.cli import build_parser

EXAMPLE = Path(__file__).parent.parent / "examples" / "github-actions.yml"
JOB: dict[str, Any] = yaml.safe_load(EXAMPLE.read_text())["jobs"]["review"]


def test_every_action_is_pinned_to_a_commit() -> None:
    actions = [step["uses"] for step in JOB["steps"] if "uses" in step]
    assert len(actions) == 3
    assert all(re.fullmatch(r"[\w/-]+@[0-9a-f]{40}", action) for action in actions)


def test_the_tool_knows_its_options() -> None:
    [script] = [step["run"] for step in JOB["steps"] if step.get("id") == "review"]
    formats = re.findall(r"review (--format \w+) --", script)
    assert formats == ["--format markdown", "--format sarif"]
    for form in formats:
        options = [*JOB["env"]["OPTIONS"].split(), *form.split()]
        assert build_parser().parse_args([*options, "--", "t.yaml"]).templates == ["t.yaml"]
