"""REL-033: a target group for servers, used by containers that have an address of their own."""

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
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    target_of,
    to_text,
)
from cfn_review.workers import is_fargate

KIND = ("TargetType",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    groups = {
        g.logical_id: g for g in architecture.of_type("AWS::ElasticLoadBalancingV2::TargetGroup")
    }
    for service in architecture.of_type("AWS::ECS::Service"):
        entries = service.get("LoadBalancers")
        for number in range(len(entries) if isinstance(entries, Seq) else 0):
            path = ("LoadBalancers", number, "TargetGroupArn")
            group = groups.get(target_of(service.get(*path)) or "")
            if group is None:
                continue
            own = _has_own_address(architecture, service)
            answer = all_of([group.exists, service.exists, _is_for_servers(group), own])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(group, KIND, answer)
            elif answer:
                steps = (
                    Evidence(f"{group.logical_id} expects servers", group.line_of(*KIND)),
                    Evidence(
                        f"the containers of {service.logical_id} have an address of their own",
                        service.line_of(*path),
                    ),
                )
                yield Problem(group, KIND, steps)


def _is_for_servers(group: Resource) -> Answer:
    kind = group.get(*KIND)
    return kind if isinstance(kind, Unknown) else kind is ABSENT or to_text(kind) == "instance"


def _has_own_address(architecture: Architecture, service: Resource) -> Answer:
    task = architecture.resources.get(target_of(service.get("TaskDefinition")) or "")
    mode = task.get("NetworkMode") if task else ABSENT
    awsvpc = mode if isinstance(mode, Unknown) else to_text(mode) == "awsvpc"
    return any_of([awsvpc, is_fargate(service)])


RULE = Rule(
    id="REL-033",
    title="Target group with the wrong target type",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The service can't start. A target group for servers takes only EC2 instances, but on "
    "Fargate, and with the network mode awsvpc, each task has an IP address of its own.",
    fix="Set TargetType to ip. It can't be changed afterwards, so CloudFormation makes a new "
    "target group. If the group has a fixed Name, change that too, or the update fails.",
    example="""
TargetType: ip
Port: 8080
Protocol: HTTP
""",
    docs="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb.html",
    check=check,
)
