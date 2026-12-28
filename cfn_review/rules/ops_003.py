"""OPS-003: an ECS deployment that goes on trying when the new containers can't start.

Only for rolling updates, because the circuit breaker works for nothing else. An alarm that stops
the deployment is good enough too.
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
    as_bool,
    negate,
    to_text,
)

BREAKER = ("DeploymentConfiguration", "DeploymentCircuitBreaker", "Enable")
ALARMS = ("DeploymentConfiguration", "Alarms", "Enable")
ROLLING = {
    ("DeploymentController", "Type"): "ECS",
    ("DeploymentConfiguration", "Strategy"): "ROLLING",
    ("SchedulingStrategy",): "REPLICA",
}
"""Settings with their defaults. With any other value this rule has nothing to say."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for service in architecture.of_type("AWS::ECS::Service"):
        if to_text(service.get("DesiredCount")) == "0":
            continue
        answer = all_of(
            [
                *(_is(service, path, default) for path, default in ROLLING.items()),
                negate(_is_on(service, BREAKER)),
                negate(_is_on(service, ALARMS)),
            ]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(service, BREAKER, answer)
        elif answer:
            text = f"nothing stops a failed deployment of {service.logical_id}"
            yield Problem(service, BREAKER, (Evidence(text, service.line_of(*BREAKER)),))


def _is(service: Resource, path: tuple[str, ...], default: str) -> Answer:
    value = service.get(*path)
    if isinstance(value, Unknown):
        return value
    return value is ABSENT or to_text(value) == default


def _is_on(service: Resource, path: tuple[str, ...]) -> Answer:
    value = service.get(*path)
    return False if value is ABSENT else as_bool(value)


RULE = Rule(
    id="OPS-003",
    title="Failed container deployment that doesn't stop",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="When a new version crashes at the start, ECS keeps starting it again. The stack update "
    "hangs until CloudFormation gives up waiting, and you learn late that something is wrong.",
    fix="Turn on the deployment circuit breaker with Rollback. ECS then stops after several failed "
    "starts and goes back to the last version that worked. It doesn't restart anything and costs "
    "nothing extra. At the very first deployment there is no version to go back to.",
    example="""
DeploymentConfiguration:
  DeploymentCircuitBreaker:
    Enable: true
    Rollback: true
""",
    docs="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/"
    "deployment-circuit-breaker.html",
    check=check,
)
