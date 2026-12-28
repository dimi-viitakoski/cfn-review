"""Every rule against its own templates in tests/rules/<id>/.

A comment marks each line where something is expected: `# expect: high`, or `# expect: unknown`
for "Could not check". Anything else a rule reports is a failure.
"""

import re
from pathlib import Path

import pytest

from cfn_review.engine import find_rules, review, rules_for
from cfn_review.join import GivenStack, join
from cfn_review.model import CouldNotCheck, Review, Rule
from cfn_review.report import json as report_json
from cfn_review.report import markdown
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import load, parse

TESTS = Path(__file__).parent
RULES = find_rules()
MARKER = re.compile(r"# expect: (\w+)")

each_rule = pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.id)


def run(path: Path, rules: list[Rule]) -> Review:
    template = load(path)
    if nested := sorted((path.parent / "nested").glob("*.yaml")):
        files = [path, *nested]
        given = [GivenStack(p.stem, load(p), p.relative_to(path.parent).as_posix()) for p in files]
        return review(path.name, join(given), rules)
    return review(path.name, resolve(template, build_scenario(template)), rules)


def expected(path: Path) -> list[tuple[int, str]]:
    lines = enumerate(path.read_text().splitlines(), start=1)
    return [(number, word) for number, line in lines for word in MARKER.findall(line)]


@each_rule
@pytest.mark.parametrize("name", ["bad", "good", "unknown"])
def test_a_rule_reports_exactly_the_marked_lines(rule: Rule, name: str) -> None:
    path = TESTS / "rules" / rule.id / f"{name}.yaml"
    if name == "unknown" and not path.exists():
        pytest.skip("this rule doesn't depend on a value that can be unknown")
    result = run(path, [rule])
    found = [(f.line, f.severity.value) for f in result.findings]
    found += [(u.line, "unknown") for u in result.unchecked]
    assert sorted(found) == expected(path)
    assert bool(found) == (name != "good")


@each_rule
def test_a_rule_is_complete(rule: Rule) -> None:
    assert rule.docs.startswith("https://docs.aws.amazon.com/")
    assert rule.why and rule.fix
    example = "\n".join("      " + line for line in rule.example.strip("\n").splitlines())
    parse(f"Resources:\n  R:\n    Type: T\n    Properties:\n{example}\n")


@pytest.mark.parametrize(
    "name",
    ["weak-template", "weak-network", "weak-app", "weak-events", "weak-storage", "weak-server"],
)
def test_the_weak_templates_give_the_agreed_reports(name: str) -> None:
    """After a deliberate change, update the .md file and read the difference."""
    result = run(TESTS / "fixtures" / f"{name}.yaml", rules_for("production"))
    assert markdown.render(result) == (TESTS / "fixtures" / f"{name}.md").read_text()


@pytest.mark.parametrize(
    "scaler",
    [
        "Type: 'AWS::AutoScaling::ScheduledAction', Properties: {AutoScalingGroupName: !Ref Unset}",
        "Type: 'AWS::AutoScalingPlans::ScalingPlan'",
    ],
)
def test_a_scaler_of_an_unknown_group_keeps_perf_002_silent(scaler: str) -> None:
    template = parse(
        "Parameters: {Unset: {Type: String}}\n"
        "Resources:\n"
        "  G: {Type: 'AWS::AutoScaling::AutoScalingGroup', Properties: {MinSize: 1, MaxSize: 4}}\n"
        f"  S: {{{scaler}}}\n"
    )
    architecture = resolve(template, build_scenario(template))
    found = [item for rule in RULES if rule.id == "PERF-002" for item in rule.check(architecture)]
    assert [type(item) for item in found] == [CouldNotCheck]


@pytest.mark.parametrize(
    ("endpoints", "found"), [(["ecr.api", "ecr.dkr", "s3"], 0), (["ecr.api", "ecr.dkr"], 1)]
)
def test_an_image_from_ecr_needs_three_endpoints(endpoints: list[str], found: int) -> None:
    text = (TESTS / "rules" / "REL-010" / "good.yaml").read_text().replace("EC2\n", "FARGATE\n")
    for number, name in enumerate(endpoints):
        text += (
            f"  Endpoint{number}:\n"
            "    Type: AWS::EC2::VPCEndpoint\n"
            f"    Properties: {{ServiceName: com.amazonaws.eu-west-1.{name}}}\n"
        )
    template = parse(text)
    [rule] = [rule for rule in RULES if rule.id == "REL-010"]
    assert len(list(rule.check(resolve(template, build_scenario(template))))) == found


def test_a_service_without_an_alarm_counts_too() -> None:
    template = parse("Resources: {Web: {Type: 'AWS::ECS::Service'}}\n")
    architecture = resolve(template, build_scenario(template))
    [rule] = [rule for rule in RULES if rule.id == "OPS-001"]
    [problem] = rule.check(architecture)
    assert problem.resource.logical_id == "Web"


def test_a_secret_from_the_command_line_is_not_a_secret_in_the_template() -> None:
    template = parse(
        "Parameters: {DbPassword: {Type: String}}\n"
        "Resources:\n"
        "  F:\n"
        "    Type: AWS::Lambda::Function\n"
        "    Properties: {Environment: {Variables: {DB_PASSWORD: !Ref DbPassword}}}\n"
    )
    architecture = resolve(template, build_scenario(template, {"DbPassword": "hunter2"}))
    [rule] = [rule for rule in RULES if rule.id == "SEC-003"]
    assert list(rule.check(architecture)) == []


def test_a_found_secret_is_never_in_the_report() -> None:
    result = run(TESTS / "rules" / "SEC-003" / "bad.yaml", RULES)
    text = markdown.render(result) + report_json.render(result)
    for secret in ("example-password", "example-value", "example0example1", "AKIA"):
        assert secret not in text


def test_the_options_of_a_download_are_not_in_the_report() -> None:
    result = run(TESTS / "rules" / "REL-009" / "bad.yaml", RULES)
    text = markdown.render(result) + report_json.render(result)
    assert "`curl`" in text
    assert "Bearer" not in text


def test_no_rule_stumbles_over_properties_that_are_not_there() -> None:
    types = ("EC2::SecurityGroupIngress", "EC2::Instance", "RDS::DBInstance", "Lambda::Function")
    template = parse(
        "Resources:\n"
        + "".join(
            f"  R{i}: {{Type: 'AWS::{kind}', Properties: !Ref 'AWS::NoValue'}}\n"
            for i, kind in enumerate(types)
        )
    )
    architecture = resolve(template, build_scenario(template))
    assert architecture.resources["R0"].properties == {}
    review("t", architecture, RULES)
