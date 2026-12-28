"""REL-018: a function reads the dead-letter queue, but nothing reads the queue in front of it.

Silent when the template shows any other reader: a server or container whose role may receive
messages from the main queue, or something outside the template that gets its name.
"""

from collections.abc import Iterator

from cfn_review.model import (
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
from cfn_review.permissions import Need, asks_for, has_unread_policies, lets_in
from cfn_review.uses import is_passed_on

QUEUE = "AWS::SQS::Queue"
SOURCE = ("EventSourceArn",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    mappings = architecture.of_type("AWS::Lambda::EventSourceMapping")
    read = {target_of(mapping.get(*SOURCE)) for mapping in mappings}
    if architecture.generated or any(isinstance(m.get(*SOURCE), Unknown) for m in mappings):
        return  # one of them may read the main queue
    main_queues: dict[str | None, list[Resource]] = {}
    for queue in architecture.of_type(QUEUE):
        lost = target_of(queue.get("RedrivePolicy", "deadLetterTargetArn"))
        main_queues.setdefault(lost, []).append(queue)
    for mapping in mappings:
        lost = target_of(mapping.get(*SOURCE))
        for queue in main_queues.get(lost, ()) if lost else ():
            if queue.logical_id in read or _has_reader(architecture, queue):
                continue
            answer = all_of([mapping.exists, queue.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(mapping, SOURCE, answer)
                continue
            text = f"nothing in the template reads {queue.logical_id}"
            steps = (
                Evidence(f"this function reads {lost}", mapping.line_of(*SOURCE)),
                Evidence(
                    f"{lost} only gets what failed in {queue.logical_id}",
                    queue.line_of("RedrivePolicy", "deadLetterTargetArn"),
                ),
                Evidence(text, queue.line),
            )
            yield Problem(mapping, SOURCE, steps)


def _has_reader(architecture: Architecture, queue: Resource) -> bool:
    """A function reads a queue through a mapping, so a role for Lambda says nothing here."""
    need = Need("sqs:ReceiveMessage", queue)
    return is_passed_on(architecture, queue.logical_id) or any(
        any(asks_for(architecture, role, need)) or has_unread_policies(role)
        for role in architecture.of_type("AWS::IAM::Role")
        if lets_in(role, "lambda.amazonaws.com") is not True
    )


RULE = Rule(
    id="REL-018",
    title="Function that reads only the dead-letter queue",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The work never gets done. A message moves to the dead-letter queue only after somebody "
    "received it several times, and here nobody does. New messages stay in the main queue until "
    "they are deleted, by default after 4 days.",
    fix="Let the event source mapping read the main queue, and allow the function's role to do so. "
    "Changing the source replaces the mapping, which stops the reading for a moment. Watch the "
    "dead-letter queue with an alarm instead.",
    example="""
FunctionName: !Ref Worker
EventSourceArn: !GetAtt Orders.Arn
""",
    docs="https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html",
    check=check,
)
