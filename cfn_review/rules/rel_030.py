"""REL-030: scaling that may leave a single container, although the service starts with more."""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
    known_int,
    target_of,
    to_text,
)

LOWEST = ("MinCapacity",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    services = {s.logical_id: s for s in architecture.of_type("AWS::ECS::Service")}
    for scaling in architecture.of_type("AWS::ApplicationAutoScaling::ScalableTarget"):
        if to_text(scaling.get("ScalableDimension")) != "ecs:service:DesiredCount":
            continue
        place = scaling.get("ResourceId")
        links = place.links if isinstance(place, Unknown) else (target_of(place),)
        service = next((services[link] for link in links if link in services), None)
        count = to_text(service.get("DesiredCount")) if service else None
        if service is None or not count or (known_int(count) or 0) < 2:
            continue
        lowest = scaling.get(*LOWEST)
        too_low = lowest if isinstance(lowest, Unknown) else to_text(lowest) in ("0", "1")
        answer = all_of([scaling.exists, service.exists, lowest is not ABSENT and too_low])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(scaling, LOWEST, answer)
        elif answer:
            text = f"scaling may go down to {to_text(lowest)}"
            steps = (
                Evidence(
                    f"{service.logical_id} starts with {count} tasks",
                    service.line_of("DesiredCount"),
                ),
                Evidence(text, scaling.line_of(*LOWEST)),
            )
            yield Problem(scaling, LOWEST, steps)


RULE = Rule(
    id="REL-030",
    title="Scaling down to a single container",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="The service starts with several tasks, but at a quiet moment scaling leaves only one. "
    "When that task or its zone fails, nothing answers until a new one has started.",
    fix="Set MinCapacity to at least 2. The second task then runs, and costs money, at night "
    "too. If one is enough for you, set DesiredCount to 1 as well, so that the template says "
    "what you mean.",
    example="""
MinCapacity: 2
MaxCapacity: 6
""",
    docs="https://docs.aws.amazon.com/autoscaling/application/APIReference/"
    "API_RegisterScalableTarget.html",
    check=check,
)
