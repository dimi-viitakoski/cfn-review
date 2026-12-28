"""PERF-002: servers or containers with room to grow, but nothing that makes them grow."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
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
    any_of,
    as_int,
    negate,
    target_of,
    to_text,
)

SCALERS = {
    "AWS::AutoScaling::ScalingPolicy": ("AutoScalingGroupName",),
    "AWS::AutoScaling::ScheduledAction": ("AutoScalingGroupName",),
    # ECS adds a scaling policy of its own.
    "AWS::ECS::CapacityProvider": ("AutoScalingGroupProvider", "AutoScalingGroupArn"),
}
SERVICE_LIMITS = "AWS::ApplicationAutoScaling::ScalableTarget"
SERVICE_SCALER = "AWS::ApplicationAutoScaling::ScalingPolicy"
KUBERNETES_TAG = "k8s.io/cluster-autoscaler/"


@dataclass
class Scalers:
    """What scales the groups, by the group's logical id or its written name."""

    by_resource: dict[str, list[Answer]] = field(default_factory=lambda: defaultdict(list))
    by_name: dict[str, list[Answer]] = field(default_factory=lambda: defaultdict(list))
    loose: list[Answer] = field(default_factory=list)
    """Reasons why any group may be scaled."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    yield from _check_groups(architecture)
    yield from _check_services(architecture)


def _check_groups(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    scalers = _find_scalers(architecture)
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        smallest, largest = as_int(group.get("MinSize")), as_int(group.get("MaxSize"))
        answer = all_of([_is_less(smallest, largest), negate(_is_scaled(group, scalers))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(group, ("MaxSize",), answer)
        elif answer:
            name = group.logical_id
            yield Problem(
                group,
                ("MaxSize",),
                (
                    Evidence(
                        f"{name} may have {smallest} to {largest} instances",
                        group.line_of("MaxSize"),
                    ),
                    Evidence(f"nothing in this template scales {name}", group.line),
                ),
            )


def _check_services(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    """The limits of an ECS service are a resource of their own, and so is what scales it."""
    for limits in architecture.of_type(SERVICE_LIMITS):
        space = limits.get("ServiceNamespace")
        smallest, largest = as_int(limits.get("MinCapacity")), as_int(limits.get("MaxCapacity"))
        answer = all_of(
            [
                space if isinstance(space, Unknown) else to_text(space) == "ecs",
                _is_less(smallest, largest),
                negate(_is_service_scaled(architecture, limits)),
            ]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(limits, ("MaxCapacity",), answer)
        elif answer:
            line = limits.line_of("MaxCapacity")
            text = f"the service may have {smallest} to {largest} tasks"
            why = f"no scaling policy or scheduled action uses {limits.logical_id}"
            yield Problem(
                limits, ("MaxCapacity",), (Evidence(text, line), Evidence(why, limits.line))
            )


def _is_service_scaled(architecture: Architecture, limits: Resource) -> Answer:
    schedule = limits.get("ScheduledActions")
    answers: list[Answer] = [schedule if isinstance(schedule, Unknown) else bool(schedule)]
    if architecture.generated:
        answers.append(Unknown("some resources are generated at deploy time"))
    for policy in architecture.of_type(SERVICE_SCALER):
        target = policy.get("ScalingTargetId")
        name, wanted = to_text(policy.get("ResourceId")), to_text(limits.get("ResourceId"))
        if target_of(target):
            answers.append(all_of([policy.exists, target_of(target) == limits.logical_id]))
        elif name and wanted:
            answers.append(all_of([policy.exists, name == wanted]))
        else:
            answers.append(Unknown(f"{policy.logical_id} may scale it"))
    return any_of(answers)


def _is_less(smallest: int | Unknown, largest: int | Unknown) -> Answer:
    if isinstance(smallest, Unknown):
        return smallest
    return largest if isinstance(largest, Unknown) else smallest < largest


def _find_scalers(architecture: Architecture) -> Scalers:
    scalers = Scalers()
    if architecture.generated:
        scalers.loose.append(Unknown("some resources are generated at deploy time"))
    if architecture.of_type("AWS::AutoScalingPlans::ScalingPlan"):
        scalers.loose.append(Unknown("a scaling plan may cover it"))
    for kind, path in SCALERS.items():
        for scaler in architecture.of_type(kind):
            value = scaler.get(*path)
            if isinstance(value, Unknown):
                scalers.loose.append(all_of([scaler.exists, value]))
            elif target := target_of(value):
                scalers.by_resource[target].append(scaler.exists)
            else:
                scalers.by_name[to_text(value) or ""].append(scaler.exists)
    return scalers


def _is_scaled(group: Resource, scalers: Scalers) -> Answer:
    name = group.get("AutoScalingGroupName")
    named: list[Answer] = []
    if isinstance(name, Unknown):
        named = [name] if scalers.by_name else []
    elif name is not ABSENT:
        named = scalers.by_name.get(to_text(name) or "", [])
    by_link = scalers.by_resource.get(group.logical_id, [])
    return any_of([*by_link, *named, *scalers.loose, _has_kubernetes_tag(group)])


def _has_kubernetes_tag(group: Resource) -> Answer:
    """The Kubernetes Cluster Autoscaler finds its groups by this tag."""
    tags = group.get("Tags")
    if isinstance(tags, Unknown):
        return tags
    return any_of(_is_kubernetes_tag(tag) for tag in tags) if isinstance(tags, Seq) else False


def _is_kubernetes_tag(tag: Any) -> Answer:
    key = tag.get("Key", ABSENT) if isinstance(tag, Map) else tag
    if not isinstance(key, Unknown):
        return (to_text(key) or "").startswith(KUBERNETES_TAG)
    # The tag often ends in a cluster name that isn't known yet.
    start = key.pieces[0] if key.pieces else ""
    if start.startswith(KUBERNETES_TAG):
        return True
    return key if KUBERNETES_TAG.startswith(start) else False


RULE = Rule(
    id="PERF-002",
    title="Scaling limits without a scaling policy",
    pillar=Pillar.PERFORMANCE_EFFICIENCY,
    severity=Severity.MEDIUM,
    why="The number of servers or containers stays the same however busy they get. When "
    "many visitors come at once, the application becomes slow, although it is allowed"
    " to grow.",
    fix="Add a scaling policy, for example one that keeps the average CPU use near a target. More "
    "servers or containers cost more, up to the maximum. If they are scaled from outside this "
    "template, or the extra room is only for updates, accept the finding with an exception.",
    example="""
KeepCpuNearTarget:
  Type: AWS::AutoScaling::ScalingPolicy
  Properties:
    AutoScalingGroupName: !Ref AppServers
    PolicyType: TargetTrackingScaling
    TargetTrackingConfiguration:
      PredefinedMetricSpecification:
        PredefinedMetricType: ASGAverageCPUUtilization
      TargetValue: 50
""",
    docs="https://docs.aws.amazon.com/autoscaling/ec2/userguide/asg-capacity-limits.html",
    check=check,
)
