"""REL-005: a function that is called without anyone waiting, and loses what it can't process.

A dead-letter queue on the EventBridge target or SNS subscription doesn't count: it catches events
that never reached the function, not events the function failed on.

Low when only schedules call the function: a failed run is skipped, but no data is lost.
"""

from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from cfn_review.lambdas import Functions, calls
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
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    functions = Functions(architecture)
    callers, any_caller = _callers(architecture, functions)
    destinations, any_destination = _destinations(architecture, functions)
    for name, function in functions.all.items():
        called = any_of([*(caller.exists for caller, _ in callers[name]), any_caller])
        queue = _is_set(function.get("DeadLetterConfig", "TargetArn"))
        caught = any_of([queue, *destinations[name], any_destination])
        answer = all_of([called, negate(caught)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(function, (), answer)
        elif answer:
            steps = [
                Evidence(f"{caller.logical_id} calls {name} and doesn't wait for the result", line)
                for caller, line in callers[name]
                if caller.exists is True
            ]
            text = f"{name} has no dead-letter queue or on-failure destination"
            steps.append(Evidence(text, function.line))
            severity = Severity.MEDIUM
            if any_caller is False and all(_is_schedule(caller) for caller, _ in callers[name]):
                severity = Severity.LOW
                text = "only a schedule calls it, so a failed run is skipped until the next one"
                steps.append(Evidence(text, callers[name][0][0].line_of("ScheduleExpression")))
            yield Problem(function, (), tuple(steps), severity)


def _is_schedule(caller: Resource) -> bool:
    return (
        caller.type == "AWS::Events::Rule"
        and caller.get("ScheduleExpression") is not ABSENT
        and caller.get("EventPattern") is ABSENT
    )


def _callers(
    architecture: Architecture, functions: Functions
) -> tuple[dict[str, list[tuple[Resource, int]]], Answer]:
    """The callers of each function, and whether any function may have one more."""
    known: dict[str, list[tuple[Resource, int]]] = defaultdict(list)
    loose: list[Answer] = []
    for resource, path, value in calls(architecture):
        function = functions.find(value)
        if isinstance(function, Unknown):
            loose.append(all_of([resource.exists, function]))
        elif function:
            known[function].append((resource, resource.line_of(*path)))
    return known, any_of(loose)


def _destinations(
    architecture: Architecture, functions: Functions
) -> tuple[dict[str, list[Answer]], Answer]:
    """The on-failure destinations of each function, and whether any may have one more."""
    known: dict[str, list[Answer]] = defaultdict(list)
    loose: list[Answer] = []
    if architecture.generated:
        loose.append(Unknown("some resources are generated at deploy time"))
    for config in architecture.of_type("AWS::Lambda::EventInvokeConfig"):
        function = functions.find(config.get("FunctionName"))
        target = _is_set(config.get("DestinationConfig", "OnFailure", "Destination"))
        if isinstance(function, Unknown):
            loose.append(all_of([config.exists, target, function]))
        elif function:
            known[function].append(all_of([config.exists, target]))
    return known, any_of(loose)


def _is_set(value: Any) -> Answer:
    return value if isinstance(value, Unknown) else value is not ABSENT


RULE = Rule(
    id="REL-005",
    title="Lambda function that loses failed events",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="Nobody waits for the result of this function. When it keeps failing, Lambda tries twice "
    "more by default and then throws the event away: an order, file or message is "
    "lost, or a planned run is skipped.",
    fix="Give the function a dead-letter queue or an on-failure destination, so failed events are "
    "kept and can be tried again. Its role needs permission to send there, and somebody must look "
    "at the queue.",
    example="""
DeadLetterConfig:
  TargetArn: !GetAtt FailedEvents.Arn
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html",
    check=check,
)
