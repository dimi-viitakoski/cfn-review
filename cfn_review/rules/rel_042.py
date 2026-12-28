"""REL-042: a DNS record that points to an id, a name or an ARN instead of an address."""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Architecture,
    AttributeRef,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    ResourceRef,
    Rule,
    Seq,
    Severity,
    Unknown,
    to_text,
)

Path = tuple[str | int, ...]
KINDS = ("A", "AAAA", "CNAME")
REF = {
    "AWS::ApiGateway::RestApi": "an id",
    "AWS::ApiGatewayV2::Api": "an id",
    "AWS::CloudFront::Distribution": "an id",
    "AWS::EC2::Instance": "an id",
    "AWS::EC2::NetworkInterface": "an id",
    "AWS::EFS::FileSystem": "an id",
    "AWS::ECS::Service": "an ARN",
    "AWS::ElasticBeanstalk::Environment": "a name",
    "AWS::ElasticLoadBalancing::LoadBalancer": "a name",
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "an ARN",
    "AWS::GlobalAccelerator::Accelerator": "an ARN",
    "AWS::OpenSearchService::Domain": "a name",
    "AWS::RDS::DBCluster": "a name",
    "AWS::RDS::DBInstance": "a name",
    "AWS::Transfer::Server": "an ARN",
}
"""What Ref gives for things that people want to reach by a name of their own."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for record, path, value in _targets(architecture):
        given = _given(architecture, value)
        if given is None or not isinstance(value, (ResourceRef, AttributeRef)):
            continue
        if isinstance(record.exists, Unknown):
            yield CouldNotCheck(record, path, record.exists)
        elif record.exists:
            text = f"the record points to {given} of {value.logical_id}, which is not an address"
            yield Problem(record, path, (Evidence(text, record.line_of(*path)),))


def _given(architecture: Architecture, value: Any) -> str | None:
    if isinstance(value, ResourceRef):
        target = architecture.resources.get(value.logical_id)
        return REF.get(target.type) if target else None
    if isinstance(value, AttributeRef):
        target = architecture.resources.get(value.logical_id)
        if target is None or target.type.startswith(("Custom::", "AWS::CloudFormation::")):
            return None
        if value.attribute.endswith("Arn"):
            return "an ARN"
        return "an id" if value.attribute.endswith("Id") else None
    return None


def _targets(architecture: Architecture) -> Iterator[tuple[Resource, Path, Any]]:
    places: list[tuple[Resource, Path]] = [
        (record, ()) for record in architecture.of_type("AWS::Route53::RecordSet")
    ]
    for group in architecture.of_type("AWS::Route53::RecordSetGroup"):
        records = group.get("RecordSets")
        for number in range(len(records) if isinstance(records, Seq) else 0):
            places.append((group, ("RecordSets", number)))
    for record, place in places:
        if to_text(record.get(*place, "Type")) not in KINDS:
            continue
        values = record.get(*place, "ResourceRecords")
        for number, value in enumerate(values if isinstance(values, Seq) else ()):
            yield record, (*place, "ResourceRecords", number), value
        alias = record.get(*place, "AliasTarget", "DNSName")
        if alias is not ABSENT:
            yield record, (*place, "AliasTarget", "DNSName"), alias


RULE = Rule(
    id="REL-042",
    title="DNS record with an invalid target",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Nobody reaches your service under its own name. For a CNAME, Route 53 accepts any "
    "text, so the stack is created without an error. For other records the deployment fails.",
    fix="Point the record to the address: DNSName of a load balancer, DomainName of a "
    "CloudFront distribution, Endpoint.Address of a database. For a Transfer server, "
    "build it from the id, as in the example. The change interrupts nothing, but "
    "other DNS servers may keep the old answer until the TTL has passed.",
    example="""
ResourceRecords:
  - !Sub ${Files.ServerId}.server.transfer.${AWS::Region}.amazonaws.com
""",
    docs="https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/"
    "resource-record-sets-values-basic.html",
    check=check,
)
