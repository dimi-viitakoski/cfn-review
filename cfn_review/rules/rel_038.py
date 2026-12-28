"""REL-038: messages from IoT that end up in one long line, so that a table reads only the first.

IoT sends each message without a line break, and Firehose only puts them one after the other.
"""

from collections.abc import Iterator

from cfn_review.lake import deliveries, tables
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
    all_of,
    target_of,
    to_text,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    read = {table.bucket: table.resource for table in tables(architecture)}
    for stream, name, bucket, _ in deliveries(architecture):
        table = read.get(bucket)
        rule = _iot_rule(architecture, stream)
        if table is None or rule is None or _may_split(stream, name):
            continue
        answer = all_of([stream.exists, rule.exists, table.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(stream, (name,), answer)
        elif answer:
            steps = (
                Evidence(f"{rule.logical_id} sends messages without a line break", rule.line),
                Evidence("nothing adds one here", stream.line_of(name)),
                Evidence(f"{table.logical_id} reads one message per line", table.line),
            )
            yield Problem(stream, (name,), steps)


def _iot_rule(architecture: Architecture, stream: Resource) -> Resource | None:
    """The rule whose messages get here, straight or through a Kinesis stream."""
    source = target_of(stream.get("KinesisStreamSourceConfiguration", "KinesisStreamARN"))
    for rule in architecture.of_type("AWS::IoT::TopicRule"):
        actions = rule.get("TopicRulePayload", "Actions")
        for action in actions if isinstance(actions, Seq) else ():
            if not isinstance(action, Map):
                continue
            kinesis, firehose = action.get("Kinesis"), action.get("Firehose")
            if isinstance(kinesis, Map) and source is not None:
                if target_of(kinesis.get("StreamName")) == source:
                    return rule
            elif (
                isinstance(firehose, Map)
                and "Separator" not in firehose
                and target_of(firehose.get("DeliveryStreamName")) == stream.logical_id
            ):
                return rule
    return None


def _may_split(stream: Resource, name: str) -> bool:
    """Whether a step on the way adds line breaks, or writes another format."""
    for part in ("ProcessingConfiguration", "DataFormatConversionConfiguration"):
        enabled = stream.get(name, part, "Enabled")
        if enabled is not ABSENT and to_text(enabled) != "false":
            return True
    return False


RULE = Rule(
    id="REL-038",
    title="IoT messages stored without line breaks",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="Athena reads each line as one message. Without line breaks, a file with a "
    "thousand messages is one line, and queries see only the first message in it.",
    fix="Let Firehose add a line break after each message. That is a setting and needs no "
    "function. It changes only new files: files that are already there have to be split once.",
    example="""
ProcessingConfiguration:
  Enabled: true
  Processors:
    - Type: AppendDelimiterToRecord
      Parameters:
        - ParameterName: Delimiter
          ParameterValue: "\\\\n"
""",
    docs="https://docs.aws.amazon.com/firehose/latest/APIReference/API_Processor.html",
    check=check,
)
