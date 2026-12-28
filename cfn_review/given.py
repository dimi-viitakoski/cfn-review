"""What a function or container is given to work with: by a variable, or in its command."""

import re
from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.lake import place_of
from cfn_review.model import (
    ABSENT,
    Architecture,
    AttributeRef,
    Map,
    Resource,
    Seq,
    Unknown,
    target_of,
    to_text,
)
from cfn_review.permissions import Need

Path = tuple[str | int, ...]

USES = {
    "AWS::S3::Bucket": ("s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"),
    "AWS::DynamoDB::Table": (
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "dynamodb:BatchGetItem",
        "dynamodb:BatchWriteItem",
    ),
    "AWS::SQS::Queue": ("sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage"),
    "AWS::SNS::Topic": ("sns:Publish", "sns:Subscribe"),
    "AWS::Kinesis::Stream": ("kinesis:PutRecord", "kinesis:PutRecords", "kinesis:GetRecords"),
    "AWS::KinesisFirehose::DeliveryStream": ("firehose:PutRecord", "firehose:PutRecordBatch"),
    "AWS::StepFunctions::StateMachine": ("states:StartExecution", "states:StartSyncExecution"),
    "AWS::Events::EventBus": ("events:PutEvents",),
    "AWS::Lambda::Function": ("lambda:InvokeFunction",),
    "AWS::OpenSearchService::Domain": ("es:ESHttpGet", "es:ESHttpPost", "es:ESHttpPut"),
    "AWS::SecretsManager::Secret": ("secretsmanager:GetSecretValue",),
    "AWS::RDS::DBCluster": ("secretsmanager:GetSecretValue",),
    "AWS::RDS::DBInstance": ("secretsmanager:GetSecretValue",),
}
"""What people do with each type. A database is in here for the secret that RDS makes for it."""

ALSO_USES = {
    "AWS::S3::Bucket": (
        "s3:GetObjectVersion",
        "s3:GetObjectTagging",
        "s3:PutObjectTagging",
        "s3:PutObjectAcl",
        "s3:ListBucketVersions",
    ),
    "AWS::DynamoDB::Table": (
        "dynamodb:DescribeTable",
        "dynamodb:ConditionCheckItem",
        "dynamodb:PartiQLSelect",
        "dynamodb:PartiQLInsert",
        "dynamodb:PartiQLUpdate",
        "dynamodb:PartiQLDelete",
        "dynamodb:CreateBackup",
        "dynamodb:ExportTableToPointInTime",
    ),
    "AWS::SQS::Queue": (
        "sqs:GetQueueAttributes",
        "sqs:SetQueueAttributes",
        "sqs:ChangeMessageVisibility",
        "sqs:PurgeQueue",
    ),
    "AWS::SNS::Topic": ("sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic"),
    "AWS::Kinesis::Stream": ("kinesis:DescribeStream", "kinesis:DescribeStreamSummary"),
    "AWS::KinesisFirehose::DeliveryStream": ("firehose:DescribeDeliveryStream",),
    "AWS::StepFunctions::StateMachine": ("states:ListExecutions", "states:DescribeStateMachine"),
    "AWS::OpenSearchService::Domain": ("es:ESHttpHead", "es:ESHttpPatch", "es:ESHttpDelete"),
    "AWS::SecretsManager::Secret": (
        "secretsmanager:DescribeSecret",
        "secretsmanager:PutSecretValue",
        "secretsmanager:UpdateSecret",
        "secretsmanager:RotateSecret",
    ),
}
"""Less usual work. A role with one of these has a use for the resource, such as counting the
messages in a queue, so without the code nothing is wrong."""

OTHER_CALLS = {
    "s3:ListBucket": ("list_objects", "list_objects_v2", "ListObjects", "ListObjectsV2"),
    "s3:PutObject": ("put_object", "upload_file", "upload_fileobj", "PutObject"),
    "s3:GetObject": ("get_object", "download_file", "download_fileobj", "head_object", "GetObject"),
    "lambda:InvokeFunction": ("invoke", "Invoke"),
}
"""Calls in the AWS libraries that have another name than the action."""

OUT = re.compile(r"^--?(out|output|dest|destination|target|to)\b")
IN = re.compile(r"^--?(in|input|src|source|from)\b")


class Worker(NamedTuple):
    """A function or container with a role of its own."""

    resource: Resource
    place: Path
    role: Path
    variables_at: Path
    variables: tuple[tuple[Path, Any], ...]
    command: tuple[tuple[Path, Any], ...] = ()
    code: str | None = None


def workers(architecture: Architecture) -> Iterator[Worker]:
    for function in architecture.of_type("AWS::Lambda::Function"):
        path: Path = ("Environment", "Variables")
        code = function.get("Code", "ZipFile")
        text = "?".join(code.pieces) if isinstance(code, Unknown) else to_text(code)
        yield Worker(function, (), ("Role",), path, _items(function, path), (), text or None)
    for task in architecture.of_type("AWS::ECS::TaskDefinition"):
        containers = task.get("ContainerDefinitions")
        for number in range(len(containers) if isinstance(containers, Seq) else 0):
            yield _container(task, ("ContainerDefinitions", number), ("TaskRoleArn",))
    for job in architecture.of_type("AWS::Batch::JobDefinition"):
        yield _container(job, ("ContainerProperties",), ("ContainerProperties", "JobRoleArn"))


def _container(resource: Resource, place: Path, role: Path) -> Worker:
    start = (*place, "Environment")
    listed = _items(resource, start)
    variables = tuple(
        ((*path, "Value"), item.get("Value")) for path, item in listed if isinstance(item, Map)
    )
    command = (*_items(resource, (*place, "EntryPoint")), *_items(resource, (*place, "Command")))
    return Worker(resource, place, role, start, variables, command)


def _items(resource: Resource, path: Path) -> tuple[tuple[Path, Any], ...]:
    value = resource.get(*path)
    if isinstance(value, Map):
        return tuple(((*path, key), item) for key, item in value.items())
    if isinstance(value, Seq):
        return tuple(((*path, number), item) for number, item in enumerate(value))
    return ()


def given_to(architecture: Architecture, value: Any) -> Resource | None:
    """The resource that a variable names. Not a part of it, such as the address of a database."""
    target = architecture.resources.get(target_of(value) or "")
    if target is None or target.type not in USES:
        return None
    attribute = value.attribute if isinstance(value, AttributeRef) else ""
    if target.type.startswith("AWS::RDS::"):
        return target if attribute == "MasterUserSecret.SecretArn" else None
    if target.type == "AWS::S3::Bucket" and attribute not in ("", "Arn"):
        return None  # an address for visitors
    return None if attribute == "StreamArn" else target


def need_of(action: str, target: Resource) -> Need:
    if action.startswith("es:"):
        return Need(action, target, inside="/x")
    return Need(action, target, objects=target.type == "AWS::S3::Bucket" and "Object" in action)


def calls_in(code: str, action: str) -> str | None:
    """The call in the code that needs this action, in Python or JavaScript."""
    name = action.partition(":")[2]
    snake = re.sub(r"(?<!^)([A-Z])", r"_\1", name).lower()
    for call in OTHER_CALLS.get(action, (snake, name)):
        written = call if call[0].islower() else f"(?:{call}Command|{call[0].lower()}{call[1:]})"
        if found := re.search(rf"\b({written})\s*\(", code):
            return found[1]
    return None


def uses_aws(code: str) -> bool:
    return re.search(r"\b(boto3|aws-sdk|@aws-sdk|botocore)\b", code) is not None


def files_in(
    architecture: Architecture, command: tuple[tuple[Path, Any], ...]
) -> Iterator[tuple[Path, Resource, str, tuple[Need, ...]]]:
    """Each `s3://bucket/folder/file` in a command, and what it takes to work with it."""
    before = ""
    for path, value in command:
        place = place_of(value)
        if place is not None:
            bucket, name = architecture.resources[place[0]], place[1]
            actions = ["s3:GetObject", "s3:PutObject"]
            if OUT.search(before):
                actions = ["s3:PutObject"]
            elif IN.search(before):
                actions = ["s3:GetObject"]
            if bucket.type == "AWS::S3::Bucket":
                needs = tuple(Need(a, bucket, objects=True, inside=name) for a in actions)
                yield path, bucket, name, needs
        before = to_text(value) or "" if value is not ABSENT else ""
