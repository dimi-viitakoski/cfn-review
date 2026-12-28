"""What AWS services do with the roles they are given, as far as one table can say it.

Each row is a fact from the AWS documentation: this kind of resource names a role here, and with it
the service works on what is named there. `own_jobs.py` has what doesn't fit into a row.
"""

from collections.abc import Iterator, Mapping
from typing import Any, NamedTuple

from cfn_review.model import (
    Architecture,
    Map,
    Resource,
    Seq,
    target_of,
    to_text,
)
from cfn_review.permissions import NAMES, Need
from cfn_review.uses import mentions

Path = tuple[str | int, ...]
Choice = tuple[Need, ...]
"""One of these is enough."""


class Job(NamedTuple):
    """Something that a service does with a role."""

    resource: Resource
    path: Path
    """Where the job is given."""
    role: Any
    role_path: Path
    service: str
    text: str
    needs: tuple[Need | Choice, ...] = ()


class Row(NamedTuple):
    type: str
    service: str
    """The first part of its name: `scheduler` for `scheduler.amazonaws.com`."""
    role: tuple[str, ...]
    place: tuple[str, ...] = ()
    """What it works on. Empty when only the trust of the role is looked at."""
    wants: Mapping[str, tuple[str, ...]] = {}
    """For each type that may be named there, what the service has to be allowed to do."""
    items: tuple[str, ...] = ()
    """The list that `role` and `place` are in, if any."""


FILES = ("s3:GetObject", "s3:PutObject", "s3:ReplicateObject")
"""Actions about the files in a bucket, not the bucket."""

START = {
    "AWS::Lambda::Function": ("lambda:InvokeFunction",),
    "AWS::SQS::Queue": ("sqs:SendMessage",),
    "AWS::SNS::Topic": ("sns:Publish",),
    "AWS::StepFunctions::StateMachine": ("states:StartExecution",),
    "AWS::Kinesis::Stream": ("kinesis:PutRecord",),
    "AWS::KinesisFirehose::DeliveryStream": ("firehose:PutRecord",),
    "AWS::Events::EventBus": ("events:PutEvents",),
    "AWS::Batch::JobQueue": ("batch:SubmitJob",),
    "AWS::CodeBuild::Project": ("codebuild:StartBuild",),
    "AWS::CodePipeline::Pipeline": ("codepipeline:StartPipelineExecution",),
    "AWS::ECS::TaskDefinition": ("ecs:RunTask",),
    "AWS::Glue::Job": ("glue:StartJobRun",),
}
"""What starts something, or sends something to it."""

READ = {
    "AWS::SQS::Queue": ("sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"),
    "AWS::Kinesis::Stream": (
        "kinesis:GetRecords",
        "kinesis:GetShardIterator",
        "kinesis:DescribeStream",
        "kinesis:ListShards",
    ),
    "AWS::DynamoDB::Table": (
        "dynamodb:GetRecords",
        "dynamodb:GetShardIterator",
        "dynamodb:DescribeStream",
    ),
}
WRITE_LOGS = {"AWS::Logs::LogGroup": ("logs:PutLogEvents",)}
WRITE_FILES = {"AWS::S3::Bucket": ("s3:PutObject",)}
READ_FILES = {"AWS::S3::Bucket": ("s3:GetObject",)}

TARGETS = ("Targets",)
TASK = ("EcsParameters", "TaskDefinitionArn")
IOT = ("TopicRulePayload", "Actions")

ROWS = (
    Row("AWS::Scheduler::Schedule", "scheduler", ("Target", "RoleArn"), ("Target", "Arn"), START),
    Row("AWS::Scheduler::Schedule", "scheduler", ("Target", "RoleArn"), ("Target", *TASK), START),
    Row("AWS::Events::Rule", "events", ("RoleArn",), ("Arn",), START, TARGETS),
    Row("AWS::Events::Rule", "events", ("RoleArn",), TASK, START, TARGETS),
    Row("AWS::Pipes::Pipe", "pipes", ("RoleArn",), ("Source",), READ),
    Row("AWS::Pipes::Pipe", "pipes", ("RoleArn",), ("Target",), START),
    Row("AWS::Pipes::Pipe", "pipes", ("RoleArn",), ("Enrichment",), START),
    Row(
        "AWS::IoT::TopicRule", "iot", ("Kinesis", "RoleArn"), ("Kinesis", "StreamName"), START, IOT
    ),
    Row(
        "AWS::IoT::TopicRule",
        "iot",
        ("Firehose", "RoleArn"),
        ("Firehose", "DeliveryStreamName"),
        START,
        IOT,
    ),
    Row("AWS::IoT::TopicRule", "iot", ("Sns", "RoleArn"), ("Sns", "TargetArn"), START, IOT),
    Row("AWS::IoT::TopicRule", "iot", ("Sqs", "RoleArn"), ("Sqs", "QueueUrl"), START, IOT),
    Row("AWS::IoT::TopicRule", "iot", ("S3", "RoleArn"), ("S3", "BucketName"), WRITE_FILES, IOT),
    Row(
        "AWS::IoT::TopicRule",
        "iot",
        ("DynamoDBv2", "RoleArn"),
        ("DynamoDBv2", "PutItem", "TableName"),
        {"AWS::DynamoDB::Table": ("dynamodb:PutItem",)},
        IOT,
    ),
    Row(
        "AWS::CodeBuild::Project",
        "codebuild",
        ("ServiceRole",),
        ("Artifacts", "Location"),
        WRITE_FILES,
    ),
    Row(
        "AWS::CodeBuild::Project", "codebuild", ("ServiceRole",), ("Source", "Location"), READ_FILES
    ),
    Row(
        "AWS::CodeBuild::Project",
        "codebuild",
        ("ServiceRole",),
        ("LogsConfig", "CloudWatchLogs", "GroupName"),
        WRITE_LOGS,
    ),
    Row(
        "AWS::CodePipeline::Pipeline",
        "codepipeline",
        ("RoleArn",),
        ("ArtifactStore", "Location"),
        {"AWS::S3::Bucket": ("s3:PutObject", "s3:GetObject")},
    ),
    Row("AWS::Glue::Job", "glue", ("Role",), ("Command", "ScriptLocation"), READ_FILES),
    Row(
        "AWS::AppSync::DataSource",
        "appsync",
        ("ServiceRoleArn",),
        ("LambdaConfig", "LambdaFunctionArn"),
        START,
    ),
    Row(
        "AWS::EC2::FlowLog",
        "vpc-flow-logs",
        ("DeliverLogsPermissionArn",),
        ("LogGroupName",),
        WRITE_LOGS,
    ),
    Row(
        "AWS::EC2::FlowLog",
        "vpc-flow-logs",
        ("DeliverLogsPermissionArn",),
        ("LogDestination",),
        WRITE_LOGS,
    ),
    Row("AWS::Logs::SubscriptionFilter", "logs", ("RoleArn",), ("DestinationArn",), START),
    Row("AWS::SNS::Subscription", "sns", ("SubscriptionRoleArn",), ("Endpoint",), START),
    Row(
        "AWS::CloudTrail::Trail",
        "cloudtrail",
        ("CloudWatchLogsRoleArn",),
        ("CloudWatchLogsLogGroupArn",),
        WRITE_LOGS,
    ),
    Row(
        "AWS::S3::Bucket",
        "s3",
        ("ReplicationConfiguration", "Role"),
        ("ReplicationConfiguration", "Rules", "Destination", "Bucket"),
        {"AWS::S3::Bucket": ("s3:ReplicateObject",)},
    ),
    Row(
        "AWS::AutoScaling::LifecycleHook",
        "autoscaling",
        ("RoleARN",),
        ("NotificationTargetARN",),
        START,
    ),
    # Only whether the service may use the role at all.
    Row("AWS::EKS::Cluster", "eks", ("RoleArn",)),
    Row("AWS::EKS::Nodegroup", "ec2", ("NodeRole",)),
    Row("AWS::EC2::Instance", "ec2", ("IamInstanceProfile",)),
    Row("AWS::ECS::TaskDefinition", "ecs-tasks", ("TaskRoleArn",)),
    Row("AWS::CodeDeploy::DeploymentGroup", "codedeploy", ("ServiceRoleArn",)),
    Row("AWS::Batch::ComputeEnvironment", "batch", ("ServiceRole",)),
    Row("AWS::Transfer::User", "transfer", ("Role",)),
    Row("AWS::SageMaker::NotebookInstance", "sagemaker", ("RoleArn",)),
    Row("AWS::StepFunctions::StateMachine", "states", ("RoleArn",)),
)


def jobs_by_table(architecture: Architecture) -> Iterator[Job]:
    for row in ROWS:
        for resource in architecture.of_type(row.type):
            for start in _starts(resource, row.items):
                role_path, path = (*start, *row.role), (*start, *row.place)
                if row.items:
                    given = resource.get(*path)
                else:
                    given = _through_lists(resource.properties, row.place)
                role = resource.get(*role_path)
                if role_path and target_of(role) is None:
                    continue
                service = f"{row.service}.amazonaws.com"
                wanted = [r for r in named_in(architecture, given) if r.type in row.wants]
                name = resource.logical_id
                if not wanted:
                    yield Job(
                        resource, role_path, role, role_path, service, f"{name} works with it"
                    )
                for target in wanted:
                    text = f"{name} works with {target.logical_id} through this role"
                    needs = tuple(need_for(a, target) for a in row.wants[target.type])
                    yield Job(resource, path, role, role_path, service, text, needs)


def _starts(resource: Resource, items: tuple[str, ...]) -> Iterator[Path]:
    if not items:
        yield ()
        return
    entries = resource.get(*items)
    for number in range(len(entries) if isinstance(entries, Seq) else 0):
        yield (*items, number)


def _through_lists(value: Any, path: tuple[str, ...]) -> Any:
    """What is at a path. Where a list is on the way, all that is in it."""
    if not path:
        return value
    if isinstance(value, Seq):
        found = Seq(value.line)
        for item, line in zip(value, value.lines, strict=True):
            found.add(_through_lists(item, path), line)
        return found
    return _through_lists(value.get(path[0]), path[1:]) if isinstance(value, Map) else None


def need_for(action: str, target: Resource) -> Need:
    """A log group's own ARN isn't enough for its streams, and a bucket's not for its files."""
    if target.type == "AWS::Logs::LogGroup":
        return Need(action, target, inside=":log-stream:x")
    if action == "dynamodb:GetRecords" or action == "dynamodb:GetShardIterator":
        return Need(action, target, inside="/stream/1")
    return Need(action, target, objects=action in FILES)


def named_in(architecture: Architecture, value: Any) -> list[Resource]:
    """The resources that a value means: by a link, or by exactly the name one of them has."""
    found = [architecture.resources.get(link) for link in mentions(value)]
    text = to_text(value)
    if text:
        found += [
            resource
            for resource in architecture.resources.values()
            if (key := NAMES.get(resource.type, ("", ""))[0]) and to_text(resource.get(key)) == text
        ]
    return [resource for resource in found if resource is not None]
