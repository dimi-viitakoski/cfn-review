"""COST-005: a NAT gateway that gives nothing access to the internet.

Either no route leads to it, or its own subnet has no way out. Silent when its subnet has a route to
something else, such as a firewall in front of the internet gateway.
"""

from collections.abc import Iterator

from cfn_review.model import (
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
    to_text,
)
from cfn_review.network import Subnet, Via, build_network
from cfn_review.uses import is_passed_on, users_of

ONLY_WATCHING = ("AWS::CloudWatch::Alarm", "AWS::CloudWatch::Dashboard")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    for nat in architecture.of_type("AWS::EC2::NatGateway"):
        subnet = network.find(nat.get("SubnetId"))
        unused, stuck = _is_unused(architecture, nat), _is_stuck(nat, subnet)
        answer = all_of([nat.exists, any_of([unused, stuck])])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(nat, (), answer)
        elif answer:
            name, steps = nat.logical_id, []
            if unused is True:
                steps.append(Evidence(f"no route in this template leads to {name}", nat.line))
            if stuck is True and isinstance(subnet, Subnet):
                place = subnet.resource
                steps += [
                    Evidence(f"{name} is in {place.logical_id}", nat.line_of("SubnetId")),
                    Evidence(f"{place.logical_id} has no route to an internet gateway", place.line),
                ]
            yield Problem(nat, (), tuple(steps))


def _is_unused(architecture: Architecture, nat: Resource) -> Answer:
    if is_passed_on(architecture, nat.logical_id):
        return False  # another stack may use it
    if architecture.generated:
        return Unknown("some resources are generated at deploy time")
    users: list[Answer] = [
        user.exists
        for user in users_of(architecture, nat.logical_id)
        if user.type not in ONLY_WATCHING
    ]
    for route in architecture.of_type("AWS::EC2::Route"):
        gateway = route.get("NatGatewayId")
        if isinstance(gateway, Unknown):
            users.append(all_of([route.exists, gateway]))
        elif (to_text(gateway) or "").startswith("nat-"):  # exported from an account
            same = Unknown("a route names a NAT gateway by its ID, which may be this one")
            users.append(all_of([route.exists, same]))
    return negate(any_of(users))


def _is_stuck(nat: Resource, subnet: Subnet | Unknown) -> Answer:
    kind = nat.get("ConnectivityType")
    if isinstance(kind, Unknown):
        return kind
    if to_text(kind) == "private":
        return False  # made for other networks, not for the internet
    if isinstance(subnet, Unknown):
        return subnet
    if any(route.via is not Via.NAT for route in subnet.routes):
        return False
    return negate(subnet.public)


RULE = Rule(
    id="COST-005",
    title="NAT gateway that provides no internet access",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.MEDIUM,
    why="You pay for this NAT gateway every hour, but no server gets internet access "
    "through it. Servers that rely on it can't download anything.",
    fix="Put the NAT gateway in a public subnet, and give the route table of each private subnet a "
    "route to it. Moving it to another subnet replaces it. If nothing needs the internet, delete "
    "it together with its Elastic IP address.",
    example="""
PrivateRoute:
  Type: AWS::EC2::Route
  Properties:
    RouteTableId: !Ref PrivateTable
    DestinationCidrBlock: 0.0.0.0/0
    NatGatewayId: !Ref Nat
""",
    docs="https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html",
    check=check,
)
