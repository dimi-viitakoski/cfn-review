"""What the tool says about itself has to be true."""

import json
import re
import sys
from pathlib import Path

import pytest

from cfn_review.cli import main
from cfn_review.coverage import SERVICES, known_types, types_of
from cfn_review.engine import find_rules, review, rules_for
from cfn_review.report import markdown
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import regen  # noqa: E402

AGAIN = "run both commands in tools/regen.py"


def test_the_list_of_known_types_is_up_to_date() -> None:
    assert (ROOT / regen.KNOWN).read_text() == regen.render_known_types(), AGAIN


def test_the_document_is_up_to_date() -> None:
    assert (ROOT / regen.RULES).read_text(encoding="utf-8") == regen.render_coverage(), AGAIN


def test_the_example_reports_are_up_to_date(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    for name, text in regen.render_examples().items():
        assert (ROOT / name).read_text(encoding="utf-8") == text, f"{name}: {AGAIN}"


def test_every_service_we_name_has_a_rule() -> None:
    assert [name for name in SERVICES if not types_of(name)] == []


def test_only_real_rules_are_named() -> None:
    assert {r for ids in known_types().values() for r in ids} <= {r.id for r in find_rules()}


def test_types_without_rules_are_named_and_the_others_not() -> None:
    template = parse(
        "Resources:\n"
        '  Hub: {Type: "AWS::EC2::CustomerGateway"}\n'
        '  Own: {Type: "Custom::Thing"}\n'
        '  Inside: {Type: "AWS::CloudFormation::Stack"}\n'
        '  Wait: {Type: "AWS::CloudFormation::WaitConditionHandle"}\n'
        '  News: {Type: "AWS::SNS::Topic"}\n'
    )
    result = review("t", resolve(template, build_scenario(template)), rules_for("production"))
    assert [n.type for n in result.not_looked_at] == [
        "AWS::CloudFormation::Stack",
        "AWS::EC2::CustomerGateway",
        "Custom::Thing",
    ]
    assert "AWS::EC2::CustomerGateway (1)" in markdown.render(result)


def test_the_command_needs_no_template(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--coverage"]) == 0
    assert re.search(r"\| S3 \| `S3::AccessPoint` \(\d+\)", capsys.readouterr().out)
    assert main(["--coverage", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert "SEC-001" in document["services"]["RDS"]["AWS::RDS::DBInstance"]


@pytest.mark.parametrize("more", [["t.yaml"], ["--format", "sarif"]])
def test_a_combination_that_means_nothing_is_an_error(more: list[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--coverage", *more])
    assert stopped.value.code == 2
