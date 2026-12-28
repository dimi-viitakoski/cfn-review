"""REL-001: everything in one Availability Zone.

For a DB subnet group it's high, because RDS refuses a group that covers only one zone.
"""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    Zone,
    target_of,
    to_text,
)
from cfn_review.network import Network, build_network, several_zones

Path = tuple[str, ...]
SUBNET_ID = re.compile(r"subnet-([0-9a-f]{8}|[0-9a-f]{17})")
"""A real one. Placeholders such as `subnet-xxx` often stand for different subnets."""
SERVICE_SUBNETS = ("NetworkConfiguration", "AwsvpcConfiguration", "Subnets")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        if group.get("VPCZoneIdentifier") is not ABSENT:
            yield from _check_subnets(network, group, ("VPCZoneIdentifier",))
        else:
            yield from _check_zones(group, ("AvailabilityZones",))
    for service in architecture.of_type("AWS::ECS::Service"):
        yield from _check_subnets(network, service, SERVICE_SUBNETS)
    for group in architecture.of_type("AWS::RDS::DBSubnetGroup"):
        yield from _check_subnets(network, group, ("SubnetIds",), refused=True)


def _check_subnets(
    network: Network, group: Resource, path: Path, refused: bool = False
) -> Iterator[Problem | CouldNotCheck]:
    subnets = group.get(*path)
    if isinstance(subnets, Unknown):
        yield CouldNotCheck(group, path, subnets)
    if not isinstance(subnets, Seq) or not subnets:
        return
    names = {_one_subnet(network, item) for item in subnets}
    if len(names) == 1 and None not in names:
        # One subnet is always in one zone, even when the zone itself is unknown.
        yield _problem(group, path, "lists only one subnet, and a subnet is in one zone", refused)
        return
    found = [network.find(item) for item in subnets]
    zones = [subnet if isinstance(subnet, Unknown) else subnet.zone for subnet in found]
    yield from _judge(group, path, zones, "all its subnets are in the same zone", refused)


def _one_subnet(network: Network, item: Any) -> str | None:
    """Its name, or None when the item could stand for several, like a nested stack's output."""
    target, text = target_of(item), to_text(item) or ""
    if target in network.subnets:
        return target
    return text if SUBNET_ID.fullmatch(text) else None


def _check_zones(group: Resource, path: Path) -> Iterator[Problem | CouldNotCheck]:
    listed = group.get(*path)
    if isinstance(listed, Unknown):
        yield CouldNotCheck(group, path, listed)
    if isinstance(listed, Seq) and listed:
        yield from _judge(group, path, [_zone(item) for item in listed], "lists one zone", False)


def _zone(item: Any) -> Zone | Unknown:
    if isinstance(item, (Zone, Unknown)):
        return item
    text = to_text(item)
    return Zone("name", text) if text else Unknown("an Availability Zone is not readable")


def _judge(
    group: Resource, path: Path, zones: list[Zone | Unknown], text: str, refused: bool
) -> Iterator[Problem | CouldNotCheck]:
    several = several_zones(zones)
    if isinstance(several, Unknown):
        yield CouldNotCheck(group, path, several)
    elif not several:
        yield _problem(group, path, text, refused)


def _problem(group: Resource, path: Path, text: str, refused: bool) -> Problem:
    line = group.line_of(*path)
    steps = [Evidence(f"{group.logical_id}: {text}", line)]
    if refused:
        steps.append(
            Evidence("RDS needs subnets in at least two zones, so creating it fails", line)
        )
    return Problem(group, path, tuple(steps), Severity.HIGH if refused else None)


RULE = Rule(
    id="REL-001",
    title="Everything in one Availability Zone",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="If that Availability Zone has a problem, everything in it stops at once. With a second "
    "zone, Auto Scaling and ECS can start replacements there, and RDS has a place for a standby.",
    fix="Add a subnet in another Availability Zone. For an Auto Scaling group this can briefly "
    "replace instances, and traffic between zones costs a little.",
    example="""
VPCZoneIdentifier:
  - !Ref SubnetInFirstZone
  - !Ref SubnetInSecondZone
""",
    docs="https://docs.aws.amazon.com/autoscaling/ec2/userguide/auto-scaling-benefits.html",
    check=check,
)
