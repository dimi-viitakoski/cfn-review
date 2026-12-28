"""REL-002: one zonal NAT gateway that subnets in several Availability Zones depend on."""

from collections.abc import Iterator
from typing import Any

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
    Seq,
    Severity,
    Unknown,
    to_text,
)
from cfn_review.network import Network, Subnet, build_network, several_zones
from cfn_review.uses import is_passed_on, users_of

PLUMBING = (
    "AWS::EC2::SubnetRouteTableAssociation",
    "AWS::EC2::SubnetNetworkAclAssociation",
    "AWS::EC2::NatGateway",
    "AWS::EC2::VPCEndpoint",
)
"""These belong to the network. A subnet with nothing else in it is still empty."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    for nat in architecture.of_type("AWS::EC2::NatGateway"):
        zonal = _is_zonal(nat)
        if isinstance(zonal, Unknown):
            yield CouldNotCheck(nat, ("AvailabilityMode",), zonal)
        elif zonal:
            yield from _check_users(architecture, network, nat)


def _is_zonal(nat: Resource) -> Answer:
    """A regional NAT gateway covers several zones by itself."""
    mode = nat.get("AvailabilityMode")
    if isinstance(mode, Unknown):
        return mode
    if mode is ABSENT:
        subnet = nat.get("SubnetId")  # placed in one subnet, so in one zone
        return Unknown("it sets neither a subnet nor a mode") if subnet is ABSENT else True
    return to_text(mode) != "regional"


def _check_users(
    architecture: Architecture, network: Network, nat: Resource
) -> Iterator[Problem | CouldNotCheck]:
    users, doubts = network.users_of(nat.logical_id)
    users = _in_use(architecture, users)
    if len(users) + len(doubts) < 2 and not network.gaps:
        return  # one subnet is in one zone
    several = several_zones([*(subnet.zone for subnet in users), *doubts, *network.gaps])
    if isinstance(several, Unknown):
        yield CouldNotCheck(nat, (), several)
    elif several:
        name = nat.logical_id
        steps = [Evidence(f"{name} is in one Availability Zone", nat.line_of("SubnetId"))]
        for subnet in users:
            text = f"{subnet.resource.logical_id} reaches the internet through {name}"
            steps.append(Evidence(text, subnet.resource.line))
        yield Problem(nat, (), tuple(steps))


def _in_use(architecture: Architecture, subnets: list[Subnet]) -> list[Subnet]:
    """Without the empty ones. When all look empty, the template only builds the network."""
    names = {subnet.resource.logical_id: subnet for subnet in subnets}
    used = [
        subnet
        for name, subnet in names.items()
        if any(user.type not in PLUMBING for user in users_of(architecture, name))
        or is_passed_on(architecture, name)
    ]
    return used if used and not _places_unknown(architecture) else subnets


def _places_unknown(architecture: Architecture) -> bool:
    """Whether something may be in a subnet that can't be read from the template."""
    resources = architecture.resources.values()
    return any(_unknown_place(r.properties) for r in resources if r.type not in PLUMBING)


def _unknown_place(value: Any, is_place: bool = False) -> bool:
    if isinstance(value, Unknown):
        return is_place and not any(value.links)
    if isinstance(value, Map):
        return any(
            _unknown_place(item, name.startswith("Subnet") or name == "VPCZoneIdentifier")
            for name, item in value.items()
        )
    return isinstance(value, Seq) and any(_unknown_place(item, is_place) for item in value)


RULE = Rule(
    id="REL-002",
    title="One NAT gateway for several Availability Zones",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="If the zone of the NAT gateway fails, the private subnets in the other zones lose their "
    "internet access too, although their own zones still work.",
    fix="Create a NAT gateway in each zone, and give the private subnets of each zone a route "
    "table that uses their own. Each extra NAT gateway adds an hourly charge, and open "
    "connections break when the route changes. A regional NAT gateway, which covers several "
    "zones by itself, is another way.",
    example="""
NatInSecondZone:
  Type: AWS::EC2::NatGateway
  Properties:
    SubnetId: !Ref PublicSubnetB
    AllocationId: !GetAtt SecondAddress.AllocationId
RouteInSecondZone:
  Type: AWS::EC2::Route
  Properties:
    RouteTableId: !Ref PrivateTableB
    DestinationCidrBlock: 0.0.0.0/0
    NatGatewayId: !Ref NatInSecondZone
""",
    docs="https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-basics.html",
    check=check,
)
