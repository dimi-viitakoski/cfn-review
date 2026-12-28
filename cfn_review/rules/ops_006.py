"""OPS-006: an alarm on a queue or stream that comes too late, or never.

- *Never*: the messages sent to a dead-letter queue don't include what another queue moves there.
- *Too late*: it waits for messages to be as old as the time after which they are deleted.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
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
    known_int,
    target_of,
    to_text,
)

SENT = ("AWS/SQS", "NumberOfMessagesSent")
AGES = {
    ("AWS/SQS", "ApproximateAgeOfOldestMessage"): ("AWS::SQS::Queue", 1),
    ("AWS/Kinesis", "GetRecords.IteratorAgeMilliseconds"): ("AWS::Kinesis::Stream", 1000),
    ("AWS/Firehose", "DeliveryToS3.DataFreshness"): ("AWS::KinesisFirehose::DeliveryStream", 1),
}
"""Which numbers are an age, what they are about, and how many of them make a second."""
LIMIT = ("Threshold",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    failed = {
        target_of(queue.get("RedrivePolicy", "deadLetterTargetArn")): queue
        for queue in architecture.of_type("AWS::SQS::Queue")
    }
    for alarm in architecture.of_type("AWS::CloudWatch::Alarm"):
        metric = (to_text(alarm.get("Namespace")) or "", to_text(alarm.get("MetricName")) or "")
        about = [architecture.resources[name] for name in _about(alarm, architecture)]
        steps: list[Evidence] = []
        path = ("MetricName",)
        if metric == SENT and about and about[0].logical_id in failed:
            name = about[0].logical_id
            text = f"{metric[1]} doesn't count what {failed[name].logical_id} moves to {name}"
            steps = [Evidence(text, alarm.line_of(*path))]
        elif metric in AGES and about:
            kind, unit = AGES[metric]
            path = LIMIT
            source = about[0] if about[0].type == kind else None
            kept = _seconds_kept(architecture, source) if source else None
            limit = known_int(alarm.get(*LIMIT))
            if kept is not None and limit is not None and limit >= kept * unit:
                steps = [
                    Evidence(
                        f"it waits until data is {limit // unit} s old", alarm.line_of(*LIMIT)
                    ),
                    Evidence(f"by then it's deleted, after {kept} s", about[0].line),
                ]
        if steps and alarm.exists is not True:
            if isinstance(alarm.exists, Unknown):
                yield CouldNotCheck(alarm, path, alarm.exists)
        elif steps:
            yield Problem(alarm, path, tuple(steps))


def _about(alarm: Resource, architecture: Architecture) -> Iterator[str]:
    dimensions = alarm.get("Dimensions")
    for item in dimensions if isinstance(dimensions, Seq) else ():
        value = item.get("Value", ABSENT) if isinstance(item, Map) else ABSENT
        name = target_of(value)
        if name in architecture.resources and name is not None:
            yield name


def _seconds_kept(architecture: Architecture, source: Resource) -> int | None:
    if source.type == "AWS::KinesisFirehose::DeliveryStream":
        path = ("KinesisStreamSourceConfiguration", "KinesisStreamARN")
        stream = architecture.resources.get(target_of(source.get(*path)) or "")
        if stream is None or stream.type != "AWS::Kinesis::Stream":
            return None
        source = stream
    is_queue = source.type == "AWS::SQS::Queue"
    value = source.get("MessageRetentionPeriod" if is_queue else "RetentionPeriodHours")
    default = 345600 if is_queue else 24
    count = default if value is ABSENT else known_int(value)
    return None if count is None else count * (1 if is_queue else 3600)


RULE = Rule(
    id="OPS-006",
    title="Alarm that triggers too late or never",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="You count on this alarm, but when it matters it stays quiet, or it goes off when the "
    "data is already gone. Nobody notices, because a quiet alarm looks like good news.",
    fix="For a dead-letter queue, watch ApproximateNumberOfMessagesVisible, which counts "
    "the messages that are waiting there. If the alarm watches an age, choose a limit"
    " well below the time the data is kept, so you have time left to act. Changing an"
    " alarm doesn't touch what it watches.",
    example="""
MetricName: ApproximateNumberOfMessagesVisible
Threshold: 0
ComparisonOperator: GreaterThanThreshold
""",
    docs="https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/"
    "sqs-available-cloudwatch-metrics.html",
    check=check,
)
