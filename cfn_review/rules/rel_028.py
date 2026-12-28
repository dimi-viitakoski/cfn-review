"""REL-028: a queue and the function that reads it, with numbers that don't fit together.

A visibility timeout below the function's timeout is left to cfn-lint, unless they are in
different stacks: it sees only one template. A limit on how many times a function runs at once
isn't looked at.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.lambdas import Functions
from cfn_review.model import (
    ABSENT,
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
    known_int,
    target_of,
    to_text,
)

VISIBLE = ("VisibilityTimeout",)
TRIES = ("RedrivePolicy", "maxReceiveCount")
KEPT = ("MessageRetentionPeriod",)
FOUR_DAYS = 345600
ADVISED = 6


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    queues = {queue.logical_id: queue for queue in architecture.of_type("AWS::SQS::Queue")}
    functions = Functions(architecture)
    for mapping in architecture.of_type("AWS::Lambda::EventSourceMapping"):
        queue = queues.get(target_of(mapping.get("EventSourceArn")) or "")
        if queue is None:
            continue
        if to_text(queue.get(*TRIES)) == "1":
            text = f"one failed try moves a message of {queue.logical_id} away"
            yield from _report(queue, TRIES, all_of([queue.exists, mapping.exists]), text)
        name = functions.find(mapping.get("FunctionName"))
        if isinstance(name, str):
            yield from _check_time(queue, functions.all[name], mapping)
    for queue in queues.values():
        yield from _check_keeping(queue, queues)


def _check_time(
    queue: Resource, function: Resource, mapping: Resource
) -> Iterator[Problem | CouldNotCheck]:
    hidden, runs = _number(queue, VISIBLE, 30), _number(function, ("Timeout",), 3)
    if not isinstance(hidden, int) or not isinstance(runs, int) or hidden >= runs * ADVISED:
        return
    apart = len({r.logical_id.rpartition("/")[0] for r in (queue, function, mapping)}) > 1
    if hidden >= runs or apart:
        answer = all_of([queue.exists, function.exists, mapping.exists])
        text = f"{queue.logical_id} hides a message for {hidden} s; the function may run {runs} s"
        yield from _report(queue, VISIBLE, answer, text, Severity.LOW if hidden >= runs else None)


def _check_keeping(
    queue: Resource, queues: dict[str, Resource]
) -> Iterator[Problem | CouldNotCheck]:
    """In a FIFO queue the time starts again in the dead-letter queue."""
    failed = queues.get(target_of(queue.get("RedrivePolicy", "deadLetterTargetArn")) or "")
    if failed is None or to_text(queue.get("FifoQueue")) == "true":
        return
    here, there = _number(queue, KEPT, FOUR_DAYS), _number(failed, KEPT, FOUR_DAYS)
    if isinstance(here, int) and isinstance(there, int) and there < here:
        text = f"{failed.logical_id} keeps messages {there} s, {queue.logical_id} {here} s"
        yield from _report(failed, KEPT, all_of([queue.exists, failed.exists]), text)


def _report(
    queue: Resource,
    path: tuple[str, ...],
    answer: Any,
    text: str,
    severity: Severity | None = None,
) -> Iterator[Problem | CouldNotCheck]:
    if isinstance(answer, Unknown):
        yield CouldNotCheck(queue, path, answer)
    elif answer:
        yield Problem(queue, path, (Evidence(text, queue.line_of(*path)),), severity)


def _number(resource: Resource, path: tuple[str, ...], default: int) -> int | None:
    value = resource.get(*path)
    return default if value is ABSENT else known_int(value)


RULE = Rule(
    id="REL-028",
    title="Queue settings that don't match the function",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="Good messages get lost or are handled twice. With a single try, one short problem "
    "moves a message away. In the dead-letter queue its age goes on counting from the start, "
    "so it may be deleted before anybody looks. And while a function still works on a message, "
    "the queue may already hand it out again.",
    fix="Allow at least 5 tries, keep messages in the dead-letter queue for 14 days, and "
    "set the visibility timeout to at least 6 times the timeout of the function. None"
    " of this restarts anything. A message that really can't be handled then comes "
    "back a few times more, and you pay for these tries.",
    example="""
VisibilityTimeout: 180
MessageRetentionPeriod: 345600
RedrivePolicy:
  deadLetterTargetArn: !GetAtt FailedOrders.Arn
  maxReceiveCount: 5
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html",
    check=check,
)
