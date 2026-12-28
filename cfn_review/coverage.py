"""What the tool covers: which rules look at which types of resources.

`known_types.json` is made from the rules by `tools/regen.py`, and a test keeps it up to date.
"""

import json
from functools import cache
from pathlib import Path

SERVICES = {
    "API Gateway": ("ApiGateway", "ApiGatewayV2"),
    "Auto Scaling": ("AutoScaling", "ApplicationAutoScaling", "AutoScalingPlans"),
    "Backup": ("Backup",),
    "Batch": ("Batch",),
    "CloudFront": ("CloudFront",),
    "CloudWatch": ("CloudWatch", "Logs"),
    "CodeBuild and CodePipeline": ("CodeBuild", "CodePipeline"),
    "Cognito": ("Cognito",),
    "Config": ("Config",),
    "DynamoDB": ("DynamoDB",),
    "EC2 and VPC": ("EC2",),
    "ECS": ("ECS",),
    "EFS": ("EFS",),
    "EKS": ("EKS",),
    "ElastiCache": ("ElastiCache",),
    "Elastic Beanstalk": ("ElasticBeanstalk",),
    "EventBridge": ("Events", "Pipes", "Scheduler"),
    "Glue": ("Glue",),
    "IAM": ("IAM",),
    "Kinesis and Firehose": ("Kinesis", "KinesisFirehose"),
    "KMS and Secrets Manager": ("KMS", "SecretsManager"),
    "Lambda": ("Lambda",),
    "Load balancers": ("ElasticLoadBalancing", "ElasticLoadBalancingV2"),
    "OpenSearch": ("OpenSearchService", "Elasticsearch"),
    "RDS": ("RDS",),
    "Route 53": ("Route53",),
    "S3": ("S3",),
    "SQS and SNS": ("SQS", "SNS"),
    "Step Functions": ("StepFunctions",),
    "Transfer": ("Transfer",),
}
"""The services that the rules are meant for, and how AWS writes them."""

FOR_EVERY_TYPE = ("SEC-003",)
"""Rules that read every resource, whatever its type."""

NOTHING_TO_CHECK = {
    "AWS::CDK::Metadata",
    "AWS::CloudFormation::WaitCondition",
    "AWS::CloudFormation::WaitConditionHandle",
}


@cache
def known_types() -> dict[str, tuple[str, ...]]:
    """The ids of the rules that look at each type. None: it only helps to understand the rest."""
    text = (Path(__file__).parent / "known_types.json").read_text(encoding="utf-8")
    return {kind: tuple(rules.split()) for kind, rules in json.loads(text).items()}


def is_known(kind: str) -> bool:
    return kind in known_types() or kind in NOTHING_TO_CHECK


def types_of(service: str) -> dict[str, tuple[str, ...]]:
    names = SERVICES[service]
    return {k: rules for k, rules in known_types().items() if k.split("::")[1] in names}


def other_types() -> dict[str, tuple[str, ...]]:
    """Types of other services that a few rules look at."""
    listed = {name for names in SERVICES.values() for name in names}
    return {k: rules for k, rules in known_types().items() if k.split("::")[1] not in listed}
