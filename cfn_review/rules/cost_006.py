"""COST-006: a Kinesis stream that is filled, but that nothing reads."""

import re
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
    to_text,
)
from cfn_review.permissions import Need, asks_for, has_unread_policies, may, role_of
from cfn_review.uses import is_named, is_passed_on, users_of

NEVER_READ = (
    "AWS::CloudWatch::Alarm",
    "AWS::Events::Rule",
    "AWS::IAM::",
    "AWS::IoT::TopicRule",
    "AWS::Kinesis::ResourcePolicy",
    "AWS::Logs::SubscriptionFilter",
)
"""They write to a stream, watch it, or only allow something."""
READS = re.compile(r"get_records|getRecords|GetRecords|subscribe_to_shard|SubscribeToShard")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    if architecture.generated:
        return
    for stream in architecture.of_type("AWS::Kinesis::Stream"):
        users = users_of(architecture, stream.logical_id)
        if (
            is_passed_on(architecture, stream.logical_id)
            or is_named(architecture, stream, "Name")
            or not users
            or any(_may_read(architecture, user, stream) for user in users)
            or _has_reader(architecture, stream)
        ):
            continue
        answer = all_of([stream.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(stream, (), answer)
        elif answer:
            text = f"{users[0].logical_id} uses {stream.logical_id}, but doesn't read it"
            steps = (
                Evidence(text, users[0].line),
                Evidence(f"nothing in the template reads {stream.logical_id}", stream.line),
            )
            yield Problem(stream, (), steps)


def _may_read(architecture: Architecture, user: Resource, stream: Resource) -> bool:
    if user.type.startswith(NEVER_READ):
        return False
    if user.type != "AWS::Lambda::Function":
        return True
    code = to_text(user.get("Code", "ZipFile"))
    if code is not None:
        return READS.search(code) is not None
    role = role_of(architecture, user.get("Role"))
    need = Need("kinesis:GetRecords", stream)
    return role is None or may(architecture, role, need) is not False


def _has_reader(architecture: Architecture, stream: Resource) -> bool:
    need = Need("kinesis:GetRecords", stream)
    roles = architecture.of_type("AWS::IAM::Role")
    return any(
        any(asks_for(architecture, role, need)) or has_unread_policies(role) for role in roles
    )


RULE = Rule(
    id="COST-006",
    title="Stream without a consumer",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.MEDIUM,
    why="You pay for each shard by the hour, but nobody reads the data. By default, the "
    "stream deletes it after a day.",
    fix="Add a reader, such as an event source mapping for a function or a Firehose "
    "stream to S3. If nothing needs the data, remove the stream and what writes to "
    "it. If a reader in another stack finds it by name, accept this finding with that"
    " reason.",
    example="""
EventSourceArn: !GetAtt Orders.Arn
FunctionName: !Ref Billing
StartingPosition: TRIM_HORIZON
""",
    docs="https://docs.aws.amazon.com/streams/latest/dev/how-do-i-size-a-stream.html",
    check=check,
)
