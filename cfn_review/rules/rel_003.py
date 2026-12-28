"""REL-003: a load balancer notices broken instances, but Auto Scaling doesn't ask it."""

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
    any_of,
    negate,
    to_text,
)

BALANCERS = ("elb", "elbv2")
"""Traffic source types. VPC Lattice has a health check type of its own."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        connections = {
            "TargetGroupARNs": _lists_something(group.get("TargetGroupARNs")),
            "LoadBalancerNames": _lists_something(group.get("LoadBalancerNames")),
            "TrafficSources": _has_balancer(group.get("TrafficSources")),
        }
        answer = all_of([negate(_asks_balancer(group)), any_of(connections.values())])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(group, ("HealthCheckType",), answer)
        elif answer:
            name = next(name for name, connected in connections.items() if connected is True)
            yield _problem(group, name)


def _asks_balancer(group: Resource) -> Answer:
    kind = group.get("HealthCheckType")
    if isinstance(kind, Unknown):
        return kind
    # Several types are written with commas. Without any, only EC2's own checks count.
    return "ELB" in [part.strip() for part in (to_text(kind) or "").split(",")]


def _lists_something(value: Any) -> Answer:
    if isinstance(value, Unknown):
        return value
    if not isinstance(value, Seq):
        return False
    return any_of(item if isinstance(item, Unknown) else True for item in value)


def _has_balancer(sources: Any) -> Answer:
    if isinstance(sources, Unknown):
        return sources
    return any_of(_is_balancer(item) for item in sources) if isinstance(sources, Seq) else False


def _is_balancer(source: Any) -> Answer:
    if isinstance(source, Unknown):
        return source
    kind = source.get("Type", ABSENT) if isinstance(source, Map) else ABSENT
    if kind is ABSENT:
        return Unknown("the type of a traffic source is not given")
    return kind if isinstance(kind, Unknown) else to_text(kind) in BALANCERS


def _problem(group: Resource, connection: str) -> Problem:
    name = group.logical_id
    if group.get("HealthCheckType") is ABSENT:
        text = "HealthCheckType is not set, so only EC2's own checks count"
    else:
        text = "HealthCheckType does not include ELB"
    return Problem(
        group,
        ("HealthCheckType",),
        (
            Evidence(f"{name} is connected to a load balancer", group.line_of(connection)),
            Evidence(text, group.line_of("HealthCheckType")),
        ),
    )


RULE = Rule(
    id="REL-003",
    title="Auto Scaling group ignores the load balancer's health checks",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="If the application on an instance crashes while the machine keeps running, Auto Scaling "
    "sees nothing wrong. The load balancer stops using that instance, but nobody replaces it, so "
    "the others carry its load.",
    fix="Set the health check type to ELB. Give new instances a grace period long enough "
    "to start, or they are replaced before they are ready, again and again. First "
    "check that the load balancer sees the instances as healthy, because Auto Scaling"
    " replaces those that aren't.",
    example="""
HealthCheckType: ELB
HealthCheckGracePeriod: 300
""",
    docs="https://docs.aws.amazon.com/autoscaling/ec2/userguide/health-checks-overview.html",
    check=check,
)
