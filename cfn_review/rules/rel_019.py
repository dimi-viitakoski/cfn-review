"""REL-019: a queue that a function reads, without a dead-letter queue.

Also names a dead-letter queue that was made but that nothing uses.
"""

import re
from collections.abc import Iterator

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
    target_of,
)
from cfn_review.uses import is_passed_on, may_mention, users_of

QUEUE = "AWS::SQS::Queue"
FOR_FAILED = re.compile(r"dlq|dead.?letter", re.IGNORECASE)
REDRIVE = ("RedrivePolicy",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    queues = {queue.logical_id: queue for queue in architecture.of_type(QUEUE)}
    for_failed = {name for q in queues.values() for name in may_mention(q.get(*REDRIVE))}
    unused = [q for q in queues.values() if _is_unused(architecture, q)]
    reported = set()
    for mapping in architecture.of_type("AWS::Lambda::EventSourceMapping"):
        name = target_of(mapping.get("EventSourceArn"))
        if name is None or name not in queues or name in for_failed or name in reported:
            continue
        if FOR_FAILED.search(queues[name].own_name):
            continue  # it's the end of the line for something else, such as a function
        queue = queues[name]
        policy = queue.get(*REDRIVE)
        missing = policy if isinstance(policy, Unknown) else policy is ABSENT
        answer = all_of([queue.exists, mapping.exists, missing])
        if answer is False:
            continue
        reported.add(name)
        if isinstance(answer, Unknown):
            yield CouldNotCheck(queue, REDRIVE, answer)
            continue
        steps = [
            Evidence(f"a function reads {name}", mapping.line_of("EventSourceArn")),
            Evidence(f"{name} has no RedrivePolicy", queue.line),
        ]
        steps += [Evidence(f"nothing uses {q.logical_id}", q.line) for q in unused]
        yield Problem(queue, REDRIVE, tuple(steps))


def _is_unused(architecture: Architecture, queue: Resource) -> bool:
    name = queue.logical_id
    if not FOR_FAILED.search(queue.own_name) or is_passed_on(architecture, name):
        return False
    return all(user.type == "AWS::SQS::QueuePolicy" for user in users_of(architecture, name))


RULE = Rule(
    id="REL-019",
    title="Queue without a dead-letter queue",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="A message that always fails is tried again and again until the queue deletes it, by "
    "default after 4 days. You pay for each try, it keeps the function busy, and in the end the "
    "message is gone without a trace.",
    fix="Make a second queue and point to it with a RedrivePolicy. AWS advises a maxReceiveCount "
    "of at least 5 with Lambda, so that a short problem doesn't move messages away. Set an alarm "
    "on the second queue: nobody looks there by accident.",
    example="""
RedrivePolicy:
  deadLetterTargetArn: !GetAtt FailedOrders.Arn
  maxReceiveCount: 5
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html",
    check=check,
)
