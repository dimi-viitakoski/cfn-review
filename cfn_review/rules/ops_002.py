"""OPS-002: a stack update changes an Auto Scaling group, but not the servers it already runs."""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    any_of,
    as_bool,
)

UPDATING = ("AutoScalingRollingUpdate", "AutoScalingInstanceRefresh")
"""Policies that replace the servers. AutoScalingReplacingUpdate does so only when told to."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        replaces = _replaces_servers(group)
        if isinstance(replaces, Unknown):
            yield CouldNotCheck(group, (), replaces)
        elif not replaces:
            text = f"{group.logical_id} has no update policy that replaces running servers"
            yield Problem(group, (), (Evidence(text, group.line),))


def _replaces_servers(group: Resource) -> Answer:
    policy = group.update_policy
    if isinstance(policy, Unknown):
        return policy
    if not isinstance(policy, Map):
        return False
    answers: list[Answer] = []
    for name in UPDATING:
        value = policy.get(name, ABSENT)
        answers.append(value if isinstance(value, Unknown) else value is not ABSENT)
    whole = policy.get("AutoScalingReplacingUpdate", ABSENT)
    if isinstance(whole, Unknown):
        answers.append(whole)
    elif isinstance(whole, Map) and "WillReplace" in whole:
        answers.append(as_bool(whole["WillReplace"]))
    return any_of(answers)


RULE = Rule(
    id="OPS-002",
    title="Stack updates don't reach running servers",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="After an update the stack says it's done, but the servers that already run keep their old "
    "setup. Only new ones get the change, so a security fix may be missing for weeks and the "
    "servers differ from each other.",
    fix="Add an update policy, so CloudFormation replaces the servers a few at a time. Each update "
    "then takes longer, and what is stored only on a server is lost. Keep MinInstancesInService "
    "below the maximum size of the group. If something else replaces the servers, accept this "
    "finding with an exception.",
    example="""
UpdatePolicy:
  AutoScalingRollingUpdate:
    MinInstancesInService: 1
    MaxBatchSize: 1
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/"
    "aws-resource-autoscaling-autoscalinggroup.html",
    check=check,
)
