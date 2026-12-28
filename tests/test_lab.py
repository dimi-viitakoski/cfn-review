"""The Learner Lab rules together: when they run, and how servers are counted."""

import pytest

from cfn_review.engine import review, rules_for
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse


def count_servers(resources: str) -> list[str]:
    template = parse(f"Parameters:\n  Any: {{Type: Number}}\nResources:\n{resources}")
    rules = [rule for rule in rules_for("learner-lab") if rule.id == "LAB-004"]
    result = review("t", resolve(template, build_scenario(template)), rules)
    found = [f"{f.severity.value} {f.resource}" for f in result.findings]
    return found + [f"unknown {u.resource}" for u in result.unchecked]


def group(name: str, properties: str) -> str:
    kind = "AWS::AutoScaling::AutoScalingGroup"
    return f"  {name}: {{Type: {kind}, Properties: {{{properties}}}}}\n"


@pytest.mark.parametrize("profile", ["production", "personal"])
def test_lab_rules_stay_out_of_other_profiles(profile: str) -> None:
    others = {rule.id for rule in rules_for(profile)}
    lab = {rule.id for rule in rules_for("learner-lab")}
    assert others < lab
    assert {rule[:4] for rule in lab - others} == {"LAB-"}


@pytest.mark.parametrize(
    ("resources", "expected"),
    [
        (group("A", "MinSize: 9, MaxSize: 9"), []),
        (group("A", "MinSize: 1, MaxSize: 10"), ["medium A"]),
        (group("A", "MinSize: 1, DesiredCapacity: 10, MaxSize: 12"), ["high A"]),
        (group("A", "MinSize: 1, MaxSize: 20"), ["critical A"]),
        (group("A", "MinSize: 1, MaxSize: 4") + group("B", "MinSize: 1, MaxSize: 6"), ["medium B"]),
        # A certain number decides, whatever is unknown.
        (group("A", "MinSize: 10, MaxSize: !Ref Any"), ["high A"]),
        (
            group("A", "MinSize: 1, MaxSize: !Ref Any") + group("B", "MinSize: 1, MaxSize: 11"),
            ["medium B"],
        ),
        (group("A", "MinSize: 1, MaxSize: 30, MixedInstancesPolicy: !Ref Any"), ["unknown A"]),
    ],
)
def test_servers_are_counted_together(resources: str, expected: list[str]) -> None:
    assert count_servers(resources) == expected
