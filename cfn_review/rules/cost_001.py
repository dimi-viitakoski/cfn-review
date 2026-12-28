"""COST-001: a NAT gateway carries S3 or DynamoDB traffic that a free endpoint could carry."""

from collections.abc import Iterator
from dataclasses import dataclass

from cfn_review.model import (
    ABSENT,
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
    target_of,
    to_text,
)
from cfn_review.network import Network, build_network


@dataclass(frozen=True)
class Service:
    name: str
    ending: str
    """The last part of its endpoint name, as in `com.amazonaws.eu-west-1.s3`."""
    types: tuple[str, ...]


SERVICES = (
    Service("S3", "s3", ("AWS::S3::Bucket",)),
    Service("DynamoDB", "dynamodb", ("AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable")),
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    used = [service for service in SERVICES if architecture.of_type(*service.types)]
    if not used:
        return
    network = build_network(architecture)
    done: set[str] = set()
    for nat in architecture.of_type("AWS::EC2::NatGateway"):
        kind = nat.get("ConnectivityType")
        if isinstance(kind, Unknown) or to_text(kind) == "private":
            continue  # a private one doesn't lead to the internet, so not to these services either
        vpc = _vpc_of(architecture, network, nat)
        if isinstance(vpc, Unknown):
            yield CouldNotCheck(nat, (), vpc)
        elif vpc not in done:
            if nat.exists is True:
                done.add(vpc)  # one endpoint serves the whole VPC, so one finding is enough
            yield from _check_vpc(architecture, network, nat, vpc, used)


def _vpc_of(architecture: Architecture, network: Network, nat: Resource) -> str | Unknown:
    value = nat.get("VpcId")
    if value is ABSENT:
        subnet = network.find(nat.get("SubnetId"))
        value = subnet if isinstance(subnet, Unknown) else subnet.resource.get("VpcId")
    vpc = target_of(value)
    if vpc in {resource.logical_id for resource in architecture.of_type("AWS::EC2::VPC")}:
        return vpc or ""
    return Unknown("its VPC is not in the template, so the endpoints may already exist")


def _check_vpc(
    architecture: Architecture, network: Network, nat: Resource, vpc: str, used: list[Service]
) -> Iterator[Problem | CouldNotCheck]:
    steps: list[Evidence] = []
    doubts: list[Unknown] = []
    for service in used:
        resources = architecture.of_type(*service.types)
        exists = any_of(resource.exists for resource in resources)
        covered = any_of([_has_endpoint(architecture, vpc, service), *network.gaps])
        answer = all_of([exists, negate(covered)])
        if isinstance(answer, Unknown):
            doubts.append(Unknown(f"{service.name}: {answer.reason}"))
        elif answer:
            example = next(resource for resource in resources if resource.exists is True)
            steps += [
                Evidence(f"the template uses {service.name}: {example.logical_id}", example.line),
                Evidence(f"{vpc} has no endpoint for {service.name}", nat.line),
            ]
    if steps:
        yield Problem(nat, (), tuple(steps))
    elif doubts:
        yield CouldNotCheck(nat, (), doubts[0])


def _has_endpoint(architecture: Architecture, vpc: str, service: Service) -> Answer:
    return any_of(
        all_of([endpoint.exists, _is_in(endpoint, vpc), _is_for(endpoint, service)])
        for endpoint in architecture.of_type("AWS::EC2::VPCEndpoint")
    )


def _is_in(endpoint: Resource, vpc: str) -> Answer:
    value = endpoint.get("VpcId")
    return value if isinstance(value, Unknown) else target_of(value) == vpc


def _is_for(endpoint: Resource, service: Service) -> Answer:
    """The region in the name is usually unknown, but the ending says which service it is."""
    name = endpoint.get("ServiceName")
    if not isinstance(name, Unknown):
        return (to_text(name) or "").endswith(f".{service.ending}")
    ending = name.pieces[-1] if name.pieces else ""
    return ending.endswith(f".{service.ending}") if "." in ending else name


RULE = Rule(
    id="COST-001",
    title="NAT gateway without free endpoints for S3 or DynamoDB",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.LOW,
    why="A NAT gateway charges for every gigabyte. When private subnets use S3 or DynamoDB, that "
    "traffic goes through it too, although a gateway endpoint would carry it at no extra charge.",
    fix="Add a gateway endpoint for the service and connect it to the route tables of the private "
    "subnets. It has no charge of its own.",
    example="""
S3Endpoint:
  Type: AWS::EC2::VPCEndpoint
  Properties:
    VpcId: !Ref Vpc
    ServiceName: !Sub com.amazonaws.${AWS::Region}.s3
    RouteTableIds:
      - !Ref PrivateTable
""",
    docs="https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html",
    check=check,
)
