import pytest

from cfn_review.model import Unknown, Zone
from cfn_review.network import Network, Subnet, Via, build_network, several_zones
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

BASE = """
Parameters:
  Unset: {Type: String}
Conditions:
  Maybe: !Equals [!Ref Unset, x]
  Never: !Equals [a, b]
Resources:
  Vpc: {Type: 'AWS::EC2::VPC'}
  Igw: {Type: 'AWS::EC2::InternetGateway'}
  Vgw: {Type: 'AWS::EC2::VPNGateway'}
  Nat: {Type: 'AWS::EC2::NatGateway'}
  Custom: {Type: 'Custom::Lookup'}
  Table: {Type: 'AWS::EC2::RouteTable', Properties: {VpcId: !Ref Vpc}}
  S: {Type: 'AWS::EC2::Subnet', Properties: {VpcId: !Ref Vpc}}
"""


def network(*lines: str) -> Network:
    template = parse(BASE + "".join(f"  {line}\n" for line in lines))
    return build_network(resolve(template, build_scenario(template)))


def subnet(*lines: str) -> Subnet:
    return network(*lines).subnets["S"]


def route(target: str, table: str = "!Ref Table", more: str = "") -> str:
    properties = f"{{RouteTableId: {table}, {target}}}"
    return f"Out: {{Type: 'AWS::EC2::Route', Properties: {properties}{more}}}"


def link(subnet_id: str = "!Ref S", table: str = "!Ref Table", more: str = "") -> str:
    properties = f"{{SubnetId: {subnet_id}, RouteTableId: {table}}}"
    kind = "AWS::EC2::SubnetRouteTableAssociation"
    return f"Link: {{Type: '{kind}', Properties: {properties}{more}}}"


LINK = link()
TO_INTERNET = route("GatewayId: !Ref Igw")


def test_a_public_subnet_with_the_steps_that_show_it() -> None:
    result = subnet(LINK, TO_INTERNET)
    assert result.public is True
    assert [(e.text, e.line) for e in result.evidence] == [
        ("S uses route table Table", 15),
        ("Table has a route to an internet gateway", 16),
    ]


@pytest.mark.parametrize(
    "gateway", ["!GetAtt Igw.InternetGatewayId", "!Sub '${Igw}'", "igw-0123456789abcdef0"]
)
def test_other_ways_to_name_an_internet_gateway(gateway: str) -> None:
    assert subnet(LINK, route(f"GatewayId: {gateway}")).public is True


@pytest.mark.parametrize(
    "lines",
    [
        [],  # the main route table of a new VPC has only a local route
        [TO_INTERNET],  # a route in a table that this subnet doesn't use
        [LINK],
        [LINK, route("NatGatewayId: !Ref Nat")],
        [LINK, route("NatGatewayId: !Ref Unset")],
        [LINK, route("GatewayId: !Ref Vgw")],
        [LINK, route("EgressOnlyInternetGatewayId: eigw-1")],
        [LINK, route("GatewayId: !Ref Igw", more=", Condition: Never")],
        [link(more=", Condition: Never"), TO_INTERNET],
        [link(subnet_id="subnet-123"), TO_INTERNET],  # an existing subnet, not this one
    ],
)
def test_private_subnets(lines: list[str]) -> None:
    result = subnet(*lines)
    assert result.public is False
    assert result.evidence == ()


@pytest.mark.parametrize(
    ("lines", "reason"),
    [
        ([LINK, route("GatewayId: !Ref Unset")], "'Unset' has no default"),
        ([LINK, route("GatewayId: !Ref Custom")], "gateway of Out is not recognised"),
        ([LINK, route("GatewayId: !Ref Igw", more=", Condition: Maybe")], "'Unset' has no default"),
        ([LINK, route("GatewayId: !Ref Igw", table="!Ref Unset")], "Out may belong to its route"),
        ([route("GatewayId: !Ref Igw", table="!GetAtt Custom.Main")], "Out may belong"),
        ([link(more=", Condition: Maybe"), TO_INTERNET], "'Unset' has no default"),
        ([link(subnet_id="!Ref Unset"), TO_INTERNET], "Link may give it another route table"),
        ([link(table="!Ref Unset")], "'Unset' has no default"),
        ([link(table="rtb-123")], "its route table is not in the template"),
        ([LINK, LINK.replace("Link:", "Link2:")], "more than one"),
        (["Fn::ForEach::Routes: [X, [a], {}]"], "generated at deploy time"),
        ([LINK, "Fn::ForEach::Routes: [X, [a], {}]"], "generated at deploy time"),
    ],
)
def test_unknown_subnets_say_why(lines: list[str], reason: str) -> None:
    public = subnet(*lines).public
    assert isinstance(public, Unknown)
    assert reason in public.reason


def test_a_certain_route_beats_the_unknown_ones() -> None:
    other = route("GatewayId: !Ref Igw", table="!Ref Unset").replace("Out:", "Other:")
    assert subnet(LINK, TO_INTERNET, other, "Fn::ForEach::Routes: [X, [a], {}]").public is True


def test_the_main_route_table_of_an_existing_vpc_is_unknown() -> None:
    line = "Old: {Type: 'AWS::EC2::Subnet', Properties: {VpcId: vpc-123}}"
    public = network(line).subnets["Old"].public
    assert isinstance(public, Unknown)
    assert "VPC that is not in the template" in public.reason


def test_routes_know_their_gateway() -> None:
    [found] = subnet(LINK, route("NatGatewayId: !Ref Nat")).routes
    assert (found.via, found.gateway) == (Via.NAT, "Nat")


def zone(text: str) -> Zone | Unknown:
    line = f"Z: {{Type: 'AWS::EC2::Subnet', Properties: {{VpcId: !Ref Vpc, {text}}}}}"
    return network(line).subnets["Z"].zone


FIRST = "AvailabilityZone: !Select [0, !GetAZs '']"


@pytest.mark.parametrize(
    ("first", "second", "same"),
    [
        (FIRST, FIRST, True),
        (FIRST, "AvailabilityZone: !Select ['0', !GetAZs {Ref: 'AWS::Region'}]", True),
        (FIRST, "AvailabilityZone: !Select [1, !GetAZs '']", False),
        ("AvailabilityZone: eu-west-1a", "AvailabilityZone: eu-west-1a", True),
        ("AvailabilityZone: eu-west-1a", "AvailabilityZone: eu-west-1b", False),
        ("AvailabilityZoneId: euw1-az1", "AvailabilityZoneId: euw1-az2", False),
    ],
)
def test_comparing_zones(first: str, second: str, same: bool) -> None:
    assert several_zones([zone(first), zone(second)]) is not same


@pytest.mark.parametrize(
    ("other", "reason"),
    [
        ("AvailabilityZone: eu-west-1a", "written in different ways"),
        ("AvailabilityZoneId: euw1-az1", "written in different ways"),
        ("AvailabilityZone: !Select [0, !GetAZs eu-west-1]", "written in different ways"),
        ("AvailabilityZone: !Ref Unset", "'Unset' has no default"),
        ("AvailabilityZone: !Select [!Ref Unset, !GetAZs '']", "'Unset' has no default"),
        ("Tags: []", "AWS chooses it"),
    ],
)
def test_zones_that_can_not_be_compared(other: str, reason: str) -> None:
    answer = several_zones([zone(FIRST), zone(other)])
    assert isinstance(answer, Unknown)
    assert reason in answer.reason


def test_two_different_zones_decide_whatever_is_unknown() -> None:
    second = zone("AvailabilityZone: !Select [1, !GetAZs '']")
    assert several_zones([zone("Tags: []"), zone(FIRST), second]) is True


NAT_ROUTE = "NatGatewayId: !Ref Nat"


@pytest.mark.parametrize(
    ("lines", "users", "doubts"),
    [
        ([], [], 0),
        ([LINK, route(NAT_ROUTE)], ["S"], 0),
        ([LINK, route("GatewayId: !Ref Igw")], [], 0),
        ([LINK, route("NatGatewayId: !Ref Unset")], [], 1),
        ([LINK, route(NAT_ROUTE, more=", Condition: Maybe")], [], 1),
        ([LINK, route(NAT_ROUTE, table="!Ref Unset")], [], 1),
        ([link(table="!Ref Unset"), route(NAT_ROUTE)], [], 1),
    ],
)
def test_who_uses_a_nat_gateway(lines: list[str], users: list[str], doubts: int) -> None:
    found, unknown = network(*lines).users_of("Nat")
    assert [subnet.resource.logical_id for subnet in found] == users
    assert len(unknown) == doubts
