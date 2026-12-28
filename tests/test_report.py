"""The engine and the Markdown report, with made-up rules."""

from collections.abc import Callable
from dataclasses import replace

import pytest

from cfn_review.engine import review
from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Review,
    Rule,
    Severity,
    Unknown,
)
from cfn_review.policy import Verdict, verdict
from cfn_review.report import json, sarif
from cfn_review.report.markdown import clean, render
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

TEMPLATE = """
Parameters:
  Env: {Type: String, Default: dev}
  DbPassword: {Type: String, Default: hunter2}
  Hidden: {Type: String, Default: hunter3, NoEcho: true}
  Missing: {Type: String}
Conditions:
  IsProd: !Equals [!Ref Env, prod]
  Odd: !Equals [!Ref DbPassword, !Ref Hidden]
  Maybe: !Equals [!Ref Missing, x]
Resources:
  Second: {Type: Bad, Properties: {A: [1, {B: 2}]}}
  First: {Type: Bad}
  Unsure: {Type: Unsure}
  MaybeBad: {Type: Bad, Condition: Maybe}
  ProdOnly: {Type: Bad, Condition: IsProd}
  Fn::ForEach::Loop: [X, [a], {}]
"""


def check(architecture: Architecture):
    for resource in reversed(architecture.of_type("Bad")):
        yield Problem(resource, ("A", 1, "B"), (Evidence("because", resource.line),))
    for resource in architecture.of_type("Unsure"):
        yield CouldNotCheck(resource, (), Unknown("no idea"))


RULE = Rule(
    "SEC-900",
    "Title",
    Pillar.SECURITY,
    Severity.MEDIUM,
    "Why.",
    "Fix.",
    "A: 1\n",
    "https://x",
    check,
)


def run(rule: Rule = RULE, **overrides: str) -> Review:
    template = parse(TEMPLATE)
    return review("t.yaml", resolve(template, build_scenario(template, overrides)), [rule])


def test_results_are_sorted_and_located() -> None:
    result = run()
    assert [(f.resource, f.line, f.path) for f in result.findings] == [
        ("Second", 12, "A[1].B"),
        ("First", 13, "A[1].B"),
    ]
    assert result.findings[0].identity == ("SEC-900", "Second", "A[1].B")


def test_a_resource_that_may_not_exist_is_not_a_finding() -> None:
    assert [(u.resource, u.reason) for u in run().unchecked] == [
        ("Unsure", "no idea"),
        ("MaybeBad", "it may not be created: parameter 'Missing' has no default"),
    ]


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (Severity.CRITICAL, Verdict.NOT_READY),
        (Severity.HIGH, Verdict.NOT_READY),
        (Severity.MEDIUM, Verdict.READY_WITH_FIXES),
        (Severity.LOW, Verdict.READY),
        (Severity.INFO, Verdict.READY),
    ],
)
def test_verdict(severity: Severity, expected: Verdict) -> None:
    assert verdict(run(replace(RULE, severity=severity))) is expected


def test_repeated_findings_share_one_explanation() -> None:
    text = render(run())
    assert "### SEC-900 Title (2 places)\n**Second**, line 12" in text
    assert "**First**, line 13" in text
    assert text.count("Why.") == text.count("Fix.") == 1


def test_a_rule_with_two_severities_is_explained_once() -> None:
    def mixed(architecture: Architecture):
        for index, problem in enumerate(architecture.of_type("Bad")[:2]):
            severity = Severity.CRITICAL if index else None
            yield Problem(problem, (), (Evidence("because", problem.line),), severity)

    text = render(run(replace(RULE, check=mixed)))
    assert text.index("## Critical") < text.index("Why.") < text.index("## Medium")
    assert text.count("Why.") == 1
    assert "see SEC-900 above" in text


def test_the_report_shows_what_was_not_reviewed() -> None:
    text = render(run())
    assert "2 medium · 3 could not be checked" in text
    assert "| Security | 2 medium, 2 not checked |" in text
    assert "- **All rules** on Fn::ForEach::Loop, line 17" in text
    assert "- ProdOnly, line 16: condition IsProd is false" in text


def test_the_report_shows_the_scenario_but_no_secrets() -> None:
    text = render(run(Env="prod", DbPassword="hunter4"))
    assert "with DbPassword, Env changed" in text
    assert "DbPassword = (hidden), Env = prod, Hidden = (hidden), Missing = not set" in text
    assert "hunter" not in text


def test_template_text_can_not_format_the_report() -> None:
    assert clean("a\n# b\x1b[2J") == "a?\\# b?\\[2J"
    assert clean("<img src=x> [a](b)") == "\\<img src=x\\> \\[a\\](b)"
    assert clean("https://a.example WWW.a.example") == "https\\://a.example WWW\\.a.example"
    assert len(clean("x" * 5000)) == 201


def test_the_same_input_gives_the_same_report() -> None:
    assert render(run()) == render(run())


SAM_TEMPLATE = """
Transform: AWS::Serverless-2016-10-31
Resources:
  One: {Type: "AWS::Serverless::Application"}
  Two: {Type: "AWS::Serverless::Application"}
  Table: {Type: "AWS::Serverless::[x](http://example)"}
"""


def test_sam_types_are_named_next_to_the_verdict() -> None:
    template = parse(SAM_TEMPLATE)
    result = review("t.yaml", resolve(template, build_scenario(template)), [])
    line = render(result).splitlines()[3]
    assert line.startswith("**Types without rules:** AWS::Serverless::Application (2), AWS")
    assert "[x](" not in line


@pytest.mark.parametrize("report", [json.render, sarif.render])
def test_programs_see_sam_types_too(report: Callable[[Review], str]) -> None:
    template = parse(SAM_TEMPLATE)
    result = review("t.yaml", resolve(template, build_scenario(template)), [])
    assert "AWS::Serverless::Application" in report(result)
    assert "AWS::Serverless" not in report(replace(result, not_looked_at=[]))
