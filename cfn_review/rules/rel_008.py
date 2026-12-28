"""REL-008: a load balancer meant for the internet, in a subnet that the internet can't reach."""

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
    all_of,
    negate,
)
from cfn_review.network import Network, build_network
from cfn_review.workers import is_internet_facing

BALANCERS = (
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::ElasticLoadBalancing::LoadBalancer",
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    for balancer in architecture.of_type(*BALANCERS):
        doubt: CouldNotCheck | None = None
        for path, item in _subnets(balancer):
            answer = all_of([is_internet_facing(balancer), negate(_is_public(network, item))])
            if answer is True:
                yield Problem(balancer, path, _evidence(network, balancer, path, item))
                break  # one is enough to show it
            if isinstance(answer, Unknown):
                doubt = CouldNotCheck(balancer, path, answer)
        else:
            if doubt:
                yield doubt


def _subnets(balancer: Resource) -> Iterator[tuple[tuple[str | int, ...], Any]]:
    subnets, mappings = balancer.get("Subnets"), balancer.get("SubnetMappings")
    for number, item in enumerate(subnets if isinstance(subnets, Seq) else ()):
        yield ("Subnets", number), item
    for number, item in enumerate(mappings if isinstance(mappings, Seq) else ()):
        if isinstance(item, Map):
            yield ("SubnetMappings", number, "SubnetId"), item.get("SubnetId", ABSENT)


def _is_public(network: Network, item: Any) -> Answer:
    subnet = network.find(item)
    return subnet if isinstance(subnet, Unknown) else subnet.public


def _evidence(
    network: Network, balancer: Resource, path: tuple[str | int, ...], item: Any
) -> tuple[Evidence, ...]:
    subnet = network.find(item)
    assert not isinstance(subnet, Unknown)
    name = subnet.resource.logical_id
    return (
        Evidence(f"{balancer.logical_id} is meant for the internet", balancer.line_of("Scheme")),
        Evidence(f"it is in {name}", balancer.line_of(*path)),
        Evidence(f"{name} has no route to an internet gateway", subnet.resource.line),
    )


RULE = Rule(
    id="REL-008",
    title="Internet-facing load balancer without an internet route",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Visitors wait until their browser gives up. The load balancer has a public address, but "
    "answers can't leave a subnet that has no route to an internet gateway.",
    fix="Put the load balancer in public subnets in two zones, and keep the servers in private "
    "ones. Changing the subnets of an Application Load Balancer doesn't replace it. If it's only "
    "for use inside the network, set Scheme to internal instead: that does replace it, and its "
    "address changes.",
    example="""
Scheme: internet-facing
Subnets:
  - !Ref PublicSubnetA
  - !Ref PublicSubnetB
""",
    docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/"
    "load-balancer-troubleshooting.html",
    check=check,
)
