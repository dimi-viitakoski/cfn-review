"""PERF-005: a stream with several shards, where every message gets the same partition key.

Only for keys in an IoT rule. What a function sends isn't looked at.
"""

from collections.abc import Iterator

from cfn_review.model import (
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
    any_of,
    known_int,
    target_of,
    to_text,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    streams = {item.logical_id: item for item in architecture.of_type("AWS::Kinesis::Stream")}
    for rule in architecture.of_type("AWS::IoT::TopicRule"):
        actions = rule.get("TopicRulePayload", "Actions")
        for number in range(len(actions) if isinstance(actions, Seq) else 0):
            start = ("TopicRulePayload", "Actions", number, "Kinesis")
            path = (*start, "PartitionKey")
            stream = streams.get(target_of(rule.get(*start, "StreamName")) or "")
            key = to_text(rule.get(*path))
            if stream is None or key is None or "${" in key:
                continue
            answer = all_of([rule.exists, stream.exists, _has_several(stream)])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(rule, path, answer)
            elif answer:
                steps = (
                    Evidence(f"every message gets the key `{key}`", rule.line_of(*path)),
                    Evidence(f"{stream.logical_id} has several shards", stream.line),
                )
                yield Problem(rule, path, steps)


def _has_several(stream: Resource) -> Answer:
    mode, shards = stream.get("StreamModeDetails", "StreamMode"), stream.get("ShardCount")
    if to_text(mode) == "ON_DEMAND":
        return True
    several = shards if isinstance(shards, Unknown) else (known_int(shards) or 0) > 1
    return any_of([several, mode if isinstance(mode, Unknown) else False])


RULE = Rule(
    id="PERF-005",
    title="One partition key for everything",
    pillar=Pillar.PERFORMANCE_EFFICIENCY,
    severity=Severity.MEDIUM,
    why="The key decides which shard gets a message. With one key, all messages go to the same "
    "shard: it's full at 1 MB or 1,000 messages a second, while you pay for the others.",
    fix="Use a key that differs between messages, such as the topic or the ID of the "
    "device. Messages with the same key stay in order, so choose what has to stay in "
    "order together. The order between devices is then no longer fixed.",
    example="""
PartitionKey: ${topic()}
""",
    docs="https://docs.aws.amazon.com/streams/latest/dev/key-concepts.html",
    check=check,
)
