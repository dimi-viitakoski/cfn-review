"""LAB-004: more servers at the same time than a Learner Lab allows.

Counts instances and Auto Scaling groups in this template. Servers that ECS, EMR or another stack
starts count for the lab too, but can't be seen here. One finding for the whole template.
"""

from collections.abc import Iterator
from dataclasses import dataclass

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
    as_int,
)

SHOWN = 5


@dataclass(frozen=True)
class Servers:
    """How many servers a resource runs at the start, and at most."""

    resource: Resource
    start: int | Unknown
    most: int | Unknown


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    found = [Servers(instance, 1, 1) for instance in architecture.of_type("AWS::EC2::Instance")] + [
        _group(group) for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup")
    ]
    certain = [s for s in found if s.resource.exists is True]
    start = sum(s.start for s in certain if isinstance(s.start, int))
    most = sum(s.most for s in certain if isinstance(s.most, int))
    if severity := _severity(start, max(start, most)):
        largest_first = sorted(certain, key=lambda s: -_known(s))
        steps = tuple(_evidence(largest_first, start, most))
        yield Problem(largest_first[0].resource, (), steps, severity)
        return
    for servers in found:  # nothing certain, so an unknown number may decide
        if isinstance(servers.most, Unknown):
            yield CouldNotCheck(servers.resource, ("MaxSize",), servers.most)
            return


def _group(group: Resource) -> Servers:
    weight = ("MixedInstancesPolicy", "LaunchTemplate", "Overrides", 0, "WeightedCapacity")
    if group.get(*weight) is not ABSENT:
        weighted = Unknown("its sizes count capacity, not servers")
        return Servers(group, weighted, weighted)
    most = as_int(group.get("MaxSize"))
    wanted = group.get("DesiredCapacity")
    start = as_int(group.get("MinSize") if wanted is ABSENT else wanted)
    return Servers(group, start, most)


def _known(servers: Servers) -> int:
    return max(n for n in (servers.start, servers.most, 0) if isinstance(n, int))


def _severity(start: int, most: int) -> Severity | None:
    if most >= lab.CLOSING_SERVERS:
        return Severity.CRITICAL
    if start > lab.MAX_SERVERS:
        return Severity.HIGH
    return Severity.MEDIUM if most > lab.MAX_SERVERS else None


def _evidence(largest_first: list[Servers], start: int, most: int) -> Iterator[Evidence]:
    for servers in largest_first[:SHOWN]:
        name = servers.resource.logical_id
        if servers.resource.type == "AWS::EC2::Instance":
            yield Evidence(f"{name} is one server", servers.resource.line)
        else:
            line = servers.resource.line_of("MaxSize")
            yield Evidence(f"{name} can grow to {_known(servers)} servers", line)
    total = f"together {start} at the start and at most {max(start, most)}"
    limit = f"{lab.GUIDE} allows {lab.MAX_SERVERS} and closes the account from"
    yield Evidence(f"{total}; {limit} {lab.CLOSING_SERVERS}", largest_first[0].resource.line)


RULE = Rule(
    id="LAB-004",
    title="More servers than a Learner Lab allows",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.HIGH,
    why="The lab terminates every server above its limit. If there are many more, it "
    "closes your account at once and deletes everything in it, even if Auto Scaling "
    "started them for you.",
    fix="Lower the sizes so that you run at most 9 servers in the region, including those"
    " of your other stacks. A group with a lower maximum can handle less load. " + lab.OTHER_LAB,
    example="""
MinSize: "1"
MaxSize: "4"
""",
    docs="https://docs.aws.amazon.com/autoscaling/ec2/userguide/asg-capacity-limits.html",
    check=check,
    only_for=lab.PROFILE,
)
