"""OPS-010: an alarm about a name that doesn't exist.

- The template gives an ARN, an address or an id where CloudWatch uses the name.
- The name is written as text, and everything of that kind in the template has another name.
"""

from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.model import (
    ABSENT,
    Architecture,
    AttributeRef,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    ResourceRef,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    target_of,
    to_text,
)
from cfn_review.wildcard import in_order

Path = tuple[str | int, ...]


class Kind(NamedTuple):
    type: str
    name: str | None
    """The property with the name. None when nobody can know the name before deploying."""
    wrong: str | None = None
    """What Ref gives, when that isn't what CloudWatch wants."""
    right: str = ""


ARN = "the ARN"
DIMENSIONS = {
    ("AWS/Lambda", "FunctionName"): Kind("AWS::Lambda::Function", "FunctionName"),
    ("AWS/SQS", "QueueName"): Kind("AWS::SQS::Queue", "QueueName", "the URL", "QueueName"),
    ("AWS/SNS", "TopicName"): Kind("AWS::SNS::Topic", "TopicName", ARN, "TopicName"),
    ("AWS/DynamoDB", "TableName"): Kind("AWS::DynamoDB::Table", "TableName"),
    ("AWS/Kinesis", "StreamName"): Kind("AWS::Kinesis::Stream", "Name"),
    ("AWS/ECS", "ClusterName"): Kind("AWS::ECS::Cluster", "ClusterName"),
    ("AWS/ECS", "ServiceName"): Kind("AWS::ECS::Service", "ServiceName", ARN, "Name"),
    ("AWS/ApplicationELB", "LoadBalancer"): Kind(
        "AWS::ElasticLoadBalancingV2::LoadBalancer", None, ARN, "LoadBalancerFullName"
    ),
    ("AWS/NetworkELB", "LoadBalancer"): Kind(
        "AWS::ElasticLoadBalancingV2::LoadBalancer", None, ARN, "LoadBalancerFullName"
    ),
    ("AWS/ApplicationELB", "TargetGroup"): Kind(
        "AWS::ElasticLoadBalancingV2::TargetGroup", None, ARN, "TargetGroupFullName"
    ),
    ("AWS/NetworkELB", "TargetGroup"): Kind(
        "AWS::ElasticLoadBalancingV2::TargetGroup", None, ARN, "TargetGroupFullName"
    ),
    ("AWS/ApiGateway", "ApiName"): Kind("AWS::ApiGateway::RestApi", "Name", "the id"),
    ("AWS/RDS", "DBInstanceIdentifier"): Kind("AWS::RDS::DBInstance", "DBInstanceIdentifier"),
    ("AWS/RDS", "DBClusterIdentifier"): Kind("AWS::RDS::DBCluster", "DBClusterIdentifier"),
    ("AWS/CodeBuild", "ProjectName"): Kind("AWS::CodeBuild::Project", "Name"),
    ("AWS/ES", "DomainName"): Kind("AWS::OpenSearchService::Domain", "DomainName"),
    ("AWS/ElasticBeanstalk", "EnvironmentName"): Kind(
        "AWS::ElasticBeanstalk::Environment", "EnvironmentName"
    ),
}


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for alarm in architecture.of_type("AWS::CloudWatch::Alarm"):
        for path, namespace, name, value in _dimensions(alarm):
            kind = DIMENSIONS.get((namespace, name))
            if kind is None:
                continue
            found = _judge(architecture, kind, name, value)
            if found is None:
                continue
            answer = found if isinstance(found, Unknown) else all_of([alarm.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(alarm, path, answer)
            elif answer and isinstance(found, str):
                yield Problem(alarm, path, (Evidence(found, alarm.line_of(*path)),))


def _judge(architecture: Architecture, kind: Kind, name: str, value: Any) -> str | Unknown | None:
    """What's wrong, why nobody knows, or None."""
    target = architecture.resources.get(target_of(value) or "")
    if target is not None:
        if target.type != kind.type:
            return None
        given = kind.wrong if isinstance(value, ResourceRef) else None
        if isinstance(value, AttributeRef) and value.attribute.endswith("Arn"):
            given = ARN
        if given is None:
            return None
        problem = f"{name} gets {given} of {target.logical_id}, not its name"
        return f"{problem}, which is {target.logical_id}.{kind.right}" if kind.right else problem
    text = to_text(value)
    if text is None or kind.name is None:
        return None
    others = list(architecture.of_type(kind.type))
    names = [other.get(kind.name) for other in others]
    if not names or any(item is ABSENT for item in names) or text in map(to_text, names):
        return None
    for item in names:
        if isinstance(item, Unknown) and _may_be(item, text):
            return item
    known = ", ".join(other.logical_id for other in others[:3])
    return f"nothing here is called `{text}`, not even {known}"


def _may_be(name: Unknown, text: str) -> bool:
    return not name.pieces or in_order(name.pieces, text)


def _dimensions(alarm: Resource) -> Iterator[tuple[Path, str, str, Any]]:
    """Each one with its place and namespace, also those inside metric math."""
    places: list[Path] = [()]
    metrics = alarm.get("Metrics")
    for number in range(len(metrics) if isinstance(metrics, Seq) else 0):
        places.append(("Metrics", number, "MetricStat", "Metric"))
    for place in places:
        namespace = to_text(alarm.get(*place, "Namespace")) or ""
        items = alarm.get(*place, "Dimensions")
        for number, item in enumerate(items if isinstance(items, Seq) else ()):
            if isinstance(item, Map):
                name = to_text(item.get("Name")) or ""
                path = (*place, "Dimensions", number, "Value")
                yield path, namespace, name, item.get("Value", ABSENT)


RULE = Rule(
    id="OPS-010",
    title="Alarm with the wrong resource name",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="CloudWatch keeps separate numbers for each name. If nothing uses this name, "
    "there are no numbers, so the alarm never goes off, and nothing tells you that it"
    " can't.",
    fix="Take the name from the resource itself: !Ref for a function or table, !GetAtt for a "
    "queue, topic, service or load balancer. Changing the alarm interrupts nothing. If the "
    "name belongs to another stack, accept this finding with that reason.",
    example="""
Dimensions:
  - Name: QueueName
    Value: !GetAtt Orders.QueueName
""",
    docs="https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html",
    check=check,
)
