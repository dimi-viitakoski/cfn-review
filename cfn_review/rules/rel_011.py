"""REL-011: a resource that needs another one, but doesn't say so.

CloudFormation creates resources at the same time unless one mentions the other or lists it in
DependsOn. An Elastic IP address on its own isn't reported: only connecting it needs the gateway.
"""

from collections.abc import Iterator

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
    target_of,
    to_text,
)
from cfn_review.uses import created_before, users_of

LISTENERS = ("AWS::ElasticLoadBalancingV2::Listener", "AWS::ElasticLoadBalancingV2::ListenerRule")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for resource, needed, need_all in _needs(architecture):
        earlier = created_before(architecture, resource.logical_id)
        missing = [other for other in needed if other.logical_id not in earlier]
        if not missing or (len(missing) < len(needed) and not need_all):
            continue
        answer: Answer = all_of([resource.exists, any_of(other.exists for other in missing)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(resource, (), answer)
        elif answer:
            other = next(other for other in missing if other.exists is True)
            name = resource.logical_id
            text = f"{name} needs {other.logical_id}, but nothing makes it wait"
            steps = (
                Evidence(text, resource.line),
                Evidence(f"{other.logical_id} is created on its own", other.line),
            )
            yield Problem(resource, (), steps)


def _needs(architecture: Architecture) -> Iterator[tuple[Resource, list[Resource], bool]]:
    """What needs which others, and whether it needs all of them or only one."""
    attachments = [
        attachment
        for attachment in architecture.of_type("AWS::EC2::VPCGatewayAttachment")
        if attachment.get("InternetGatewayId") is not ABSENT
    ]
    for route in architecture.of_type("AWS::EC2::Route"):
        yield route, _with(attachments, "InternetGatewayId", route.get("GatewayId")), False
    for nat in architecture.of_type("AWS::EC2::NatGateway"):
        kind = nat.get("ConnectivityType")
        if not isinstance(kind, Unknown) and to_text(kind) != "private":
            yield nat, _with(attachments, "VpcId", _vpc_of(architecture, nat)), False
    for address in architecture.of_type("AWS::EC2::EIP"):
        server = architecture.resources.get(target_of(address.get("InstanceId")) or "")
        if server:
            yield address, _with(attachments, "VpcId", _vpc_of(architecture, server)), False
    for service in architecture.of_type("AWS::ECS::Service"):
        yield service, _listeners(architecture, service), False
    methods = architecture.of_type("AWS::ApiGateway::Method")
    for deployment in architecture.of_type("AWS::ApiGateway::Deployment"):
        yield deployment, _with(methods, "RestApiId", deployment.get("RestApiId")), True


def _with(resources: list[Resource], name: str, value: object) -> list[Resource]:
    """Those where this property points to the same resource as the value."""
    target = target_of(value)
    return [r for r in resources if target and target_of(r.get(name)) == target]


def _vpc_of(architecture: Architecture, resource: Resource) -> object:
    subnet = architecture.resources.get(target_of(resource.get("SubnetId")) or "")
    return subnet.get("VpcId") if subnet else ABSENT


def _listeners(architecture: Architecture, service: Resource) -> list[Resource]:
    balancers = service.get("LoadBalancers")
    found = []
    for index in range(len(balancers) if isinstance(balancers, list) else 0):
        group = target_of(service.get("LoadBalancers", index, "TargetGroupArn"))
        found += [r for r in users_of(architecture, group or "") if r.type in LISTENERS]
    return found


RULE = Rule(
    id="REL-011",
    title="Created in the wrong order",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="The deployment can fail one day and work the next. CloudFormation creates resources at "
    "the same time unless the template shows that one needs the other, and here it doesn't.",
    fix="Add DependsOn with the name of the resource it needs. For an API deployment, list every "
    "method. This only changes the order; nothing that already runs is replaced.",
    example="""
RouteToInternet:
  Type: AWS::EC2::Route
  DependsOn: GatewayAttachment
  Properties:
    RouteTableId: !Ref PublicTable
    DestinationCidrBlock: 0.0.0.0/0
    GatewayId: !Ref Gateway
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/"
    "aws-attribute-dependson.html",
    check=check,
)
