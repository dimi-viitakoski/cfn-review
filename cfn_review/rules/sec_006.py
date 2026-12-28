"""SEC-006: a database that may be placed in a subnet with a route to the internet."""

from collections.abc import Iterator

from cfn_review.model import (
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
    target_of,
)
from cfn_review.network import Network, build_network

SUBNETS = "SubnetIds"


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    for group in architecture.of_type("AWS::RDS::DBSubnetGroup"):
        ids = group.get(SUBNETS)
        if isinstance(ids, Unknown):
            yield CouldNotCheck(group, (SUBNETS,), ids)
        elif isinstance(ids, Seq):
            yield from _check_group(architecture, network, group, ids)


def _check_group(
    architecture: Architecture, network: Network, group: Resource, ids: Seq
) -> Iterator[Problem | CouldNotCheck]:
    steps: list[Evidence] = []
    doubts: list[Unknown] = []
    for index, item in enumerate(ids):
        subnet = network.find(item)
        if isinstance(subnet, Unknown):
            doubts.append(subnet)
        elif isinstance(subnet.public, Unknown):
            reason = f"{subnet.resource.logical_id} may be public: {subnet.public.reason}"
            doubts.append(Unknown(reason))
        elif subnet.public:
            text = f"{group.logical_id} contains {subnet.resource.logical_id}"
            steps += [Evidence(text, group.line_of(SUBNETS, index)), *subnet.evidence]
    if steps:
        users = _databases_in(architecture, group)
        yield Problem(group, (SUBNETS,), tuple(dict.fromkeys([*users, *steps])))
    elif doubts:
        yield CouldNotCheck(group, (SUBNETS,), doubts[0])


def _databases_in(architecture: Architecture, group: Resource) -> list[Evidence]:
    name = "DBSubnetGroupName"
    return [
        Evidence(f"{database.logical_id} uses {group.logical_id}", database.line_of(name))
        for database in architecture.of_type("AWS::RDS::DBInstance", "AWS::RDS::DBCluster")
        if database.exists is True and target_of(database.get(name)) == group.logical_id
    ]


RULE = Rule(
    id="SEC-006",
    title="Database in a public subnet",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="In a public subnet, only the settings of the database keep the internet out: a public "
    "address and an open security group are enough to expose it. A private subnet has no direct "
    "route to the internet, so the same mistakes don't expose it.",
    fix="Use only private subnets in the subnet group, in at least two Availability Zones. "
    "Changing the subnet group of an existing database can cause downtime, and anything that "
    "connects from outside the VPC loses access.",
    example="""
SubnetIds:
  - !Ref PrivateSubnetA
  - !Ref PrivateSubnetB
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-46",
    check=check,
)
