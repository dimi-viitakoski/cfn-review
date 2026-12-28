"""REL-023: an ECS service that may stop all its tasks during a deployment.

Only behind a load balancer, because then somebody is waiting for an answer. Silent for a single
task that must never run twice: that needs exactly these settings.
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
    Seq,
    Severity,
    Unknown,
    all_of,
    to_text,
)

MINIMUM = ("DeploymentConfiguration", "MinimumHealthyPercent")
MAXIMUM = ("DeploymentConfiguration", "MaximumPercent")
ROLLING = {
    ("DeploymentController", "Type"): "ECS",
    ("DeploymentConfiguration", "Strategy"): "ROLLING",
    ("SchedulingStrategy",): "REPLICA",
}
"""Settings with their defaults. With any other value the minimum means something else."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for service in architecture.of_type("AWS::ECS::Service"):
        balancers = service.get("LoadBalancers")
        count = to_text(service.get("DesiredCount"))
        if not isinstance(balancers, Seq) or not len(balancers) or count == "0":
            continue
        if count in (None, "1") and _may_be_100(service):
            continue
        answer = all_of(
            [
                service.exists,
                _is(service, MINIMUM, "0", "100"),
                *(_is(service, path, value, value) for path, value in ROLLING.items()),
            ]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(service, MINIMUM, answer)
        elif answer:
            text = f"0% of the tasks of {service.logical_id} have to stay up during a deployment"
            yield Problem(service, MINIMUM, (Evidence(text, service.line_of(*MINIMUM)),))


def _may_be_100(service: Resource) -> bool:
    maximum = service.get(*MAXIMUM)
    return isinstance(maximum, Unknown) or to_text(maximum) == "100"


def _is(service: Resource, path: tuple[str, ...], wanted: str, default: str) -> Answer:
    value = service.get(*path)
    if isinstance(value, Unknown):
        return value
    return (default if value is ABSENT else to_text(value)) == wanted


RULE = Rule(
    id="REL-023",
    title="Deployment that may stop every container",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="ECS may stop all old tasks before the new ones are ready. Until they are, the load "
    "balancer has nowhere to send visitors and answers with an error, at every deployment.",
    fix="Set MinimumHealthyPercent to 100 and MaximumPercent to 200. ECS then starts the new tasks "
    "first, which needs room for both for a few minutes. On your own servers with a fixed host "
    "port there may be no such room: use 50 there, with at least two tasks.",
    example="""
DeploymentConfiguration:
  MinimumHealthyPercent: 100
  MaximumPercent: 200
""",
    docs="https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentConfiguration.html",
    check=check,
)
