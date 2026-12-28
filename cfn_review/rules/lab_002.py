"""LAB-002: a server or database larger than a Learner Lab allows."""

from collections.abc import Iterator, Sequence

from cfn_review import lab
from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    to_text,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for resource, start in lab.launch_settings(architecture):
        yield from _check(resource, (*start, "InstanceType"), lab.SERVER_SIZES)
    overrides = ("MixedInstancesPolicy", "LaunchTemplate", "Overrides")
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        for item in lab.items(group, *overrides):
            yield from _check(group, (*item, "InstanceType"), lab.SERVER_SIZES)
    for database in architecture.of_type("AWS::RDS::DBInstance"):
        yield from _check(database, ("DBInstanceClass",), lab.DATABASE_SIZES)


def _check(
    resource: Resource, path: lab.Path, allowed: Sequence[str]
) -> Iterator[Problem | CouldNotCheck]:
    value = resource.get(*path)
    if isinstance(value, Unknown):
        yield CouldNotCheck(resource, path, value)
        return
    size = (to_text(value) or "").rpartition(".")[2]
    if value is ABSENT or size in allowed:
        return
    text = f"the size is {lab.safe_name(size)}; the largest in {lab.GUIDE} is {allowed[-1]}"
    yield Problem(resource, path, (Evidence(text, resource.line_of(*path)),))


RULE = Rule(
    id="LAB-002",
    title="Size that a Learner Lab doesn't allow",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.HIGH,
    why="The lab refuses or removes a server or database of this size. Going over its limits can "
    "even close your lab account, and everything in it is deleted.",
    fix="Choose large or smaller for a server, and medium or smaller for a database. A "
    "smaller size also saves your lab budget. If the stack is already running, the "
    "change restarts the server or database. " + lab.OTHER_LAB,
    example="""
InstanceType: t3.small
""",
    docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-types.html",
    check=check,
    only_for=lab.PROFILE,
)
