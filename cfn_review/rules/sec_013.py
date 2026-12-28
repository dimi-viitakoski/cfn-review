"""SEC-013: a device in AWS IoT that may do everything with everything."""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    to_text,
)
from cfn_review.statements import has_effect, part, statements_of


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for policy in architecture.of_type("AWS::IoT::Policy"):
        for path, statement in statements_of(policy):
            limit = part(statement, "Condition")
            answer = all_of(
                [
                    policy.exists,
                    has_effect(statement, "Allow"),
                    _has(part(statement, "Action"), ("*", "iot:*")),
                    _has(part(statement, "Resource"), ("*",)),
                    limit if isinstance(limit, Unknown) else limit is ABSENT,
                ]
            )
            if isinstance(answer, Unknown):
                yield CouldNotCheck(policy, path, answer)
            elif answer:
                text = f"{policy.logical_id} allows every IoT action on every topic and device"
                yield Problem(policy, path, (Evidence(text, policy.line_of(*path)),))


def _has(value: Any, wanted: tuple[str, ...]) -> Answer:
    items = value if isinstance(value, Seq) else (value,)
    return any_of(_is(item, wanted) for item in items)


def _is(item: Any, wanted: tuple[str, ...]) -> Answer:
    if isinstance(item, Unknown):  # `arn:${AWS::Partition}:iot:...` can't become a star
        return item if "".join(item.pieces) in ("", *wanted) else False
    return to_text(item) in wanted


RULE = Rule(
    id="SEC-013",
    title="IoT device with full permissions",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="A device is easy to steal, and its certificate goes with it. With this policy one "
    "certificate can read the messages of all devices, send messages in their name and change "
    "their settings.",
    fix="Let each device connect only under its own name, and send and read only its own "
    "topics. Policy variables do that with one policy for all. Devices that use "
    "another name or topic stop working, so first check what they really use.",
    example="""
Statement:
  - Effect: Allow
    Action: iot:Connect
    Resource: arn:aws:iot:eu-west-1:123456789012:client/${iot:Connection.Thing.ThingName}
  - Effect: Allow
    Action: iot:Publish
    Resource: arn:aws:iot:eu-west-1:123456789012:topic/readings/${iot:Connection.Thing.ThingName}
""",
    docs="https://docs.aws.amazon.com/iot/latest/developerguide/security-best-practices.html",
    check=check,
)
