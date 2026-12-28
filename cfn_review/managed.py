"""What some policies made by AWS allow. The ones that occur most in real templates.

From the AWS Managed Policy Reference, read on 2026-12-24:
https://docs.aws.amazon.com/aws-managed-policy/latest/reference/policy-list.html

Any other policy is unknown. AWS sometimes adds actions and rarely takes one away. Where a policy
has a very long list, it's written wider here, so that a rule stays silent rather than wrong.
"""

from typing import NamedTuple


class Grant(NamedTuple):
    actions: tuple[str, ...]
    resource: str = "*"


LOGS = ("logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents")
PULL = (
    "ecr:GetAuthorizationToken",
    "ecr:BatchCheckLayerAvailability",
    "ecr:GetDownloadUrlForLayer",
    "ecr:BatchGetImage",
)
LOOK = ("*:Describe*", "*:Get*", "*:List*", "*:BatchGet*")

MANAGED: dict[str, tuple[Grant, ...]] = {
    "AdministratorAccess": (Grant(("*",)),),
    "PowerUserAccess": (Grant(("*",)),),
    "ReadOnlyAccess": (Grant((*LOOK, "*:Query", "*:Scan", "kms:Decrypt", "sqs:Receive*")),),
    "AWSLambdaBasicExecutionRole": (Grant(LOGS),),
    "AWSLambdaVPCAccessExecutionRole": (
        Grant(
            (
                *LOGS,
                "ec2:CreateNetworkInterface",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeSubnets",
                "ec2:DeleteNetworkInterface",
                "ec2:AssignPrivateIpAddresses",
                "ec2:UnassignPrivateIpAddresses",
            )
        ),
    ),
    "AWSLambdaSQSQueueExecutionRole": (
        Grant((*LOGS, "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes")),
    ),
    "AWSLambdaDynamoDBExecutionRole": (
        Grant(
            (
                *LOGS,
                "dynamodb:DescribeStream",
                "dynamodb:GetRecords",
                "dynamodb:GetShardIterator",
                "dynamodb:ListStreams",
            )
        ),
    ),
    "AWSLambdaKinesisExecutionRole": (
        Grant(
            (
                *LOGS,
                "kinesis:DescribeStream",
                "kinesis:DescribeStreamSummary",
                "kinesis:GetRecords",
                "kinesis:GetShardIterator",
                "kinesis:ListShards",
                "kinesis:ListStreams",
                "kinesis:SubscribeToShard",
            )
        ),
    ),
    "AWSLambdaRole": (Grant(("lambda:InvokeFunction",)),),
    "AWSLambdaExecute": (
        Grant(("logs:*",)),
        Grant(("s3:GetObject", "s3:PutObject"), "arn:aws:s3:::*"),
    ),
    "AmazonECSTaskExecutionRolePolicy": (Grant((*PULL, *LOGS[1:])),),
    "AmazonEC2ContainerRegistryReadOnly": (Grant((*PULL, "ecr:Get*", "ecr:List*")),),
    "AmazonEC2ContainerRegistryPowerUser": (Grant(("ecr:*",)),),
    "AmazonSSMManagedInstanceCore": (Grant(("ssm:*", "ssmmessages:*", "ec2messages:*")),),
    "CloudWatchAgentServerPolicy": (
        Grant((*LOGS, "logs:*", "cloudwatch:PutMetricData", "xray:*", "ec2:Describe*")),
        Grant(("ssm:GetParameter",), "arn:aws:ssm:*:*:parameter/AmazonCloudWatch-*"),
    ),
    "CloudWatchLogsFullAccess": (Grant(("logs:*", "cloudwatch:*")),),
    "AWSXRayDaemonWriteAccess": (Grant(("xray:*",)),),
    "AWS_ConfigRole": (Grant((*LOOK, *LOGS)),),
    "AWSGlueServiceRole": (
        Grant(
            (
                "glue:*",
                "s3:GetBucketLocation",
                "s3:ListBucket",
                "s3:ListAllMyBuckets",
                "s3:GetBucketAcl",
                "ec2:*",
                "iam:*",
                "cloudwatch:PutMetricData",
                *LOGS,
            )
        ),
        Grant(("s3:GetObject", "s3:PutObject", "s3:DeleteObject"), "arn:aws:s3:::aws-glue-*/*"),
    ),
    "AmazonS3FullAccess": (Grant(("s3:*", "s3-object-lambda:*")),),
    "AmazonS3ReadOnlyAccess": (Grant(("s3:Get*", "s3:List*", "s3:Describe*")),),
    "AmazonDynamoDBFullAccess": (
        Grant(("dynamodb:*", "dax:*", "cloudwatch:*", "kms:ListAliases")),
    ),
    "AmazonDynamoDBReadOnlyAccess": (
        Grant((*LOOK, "dynamodb:Query", "dynamodb:Scan", "dynamodb:PartiQLSelect")),
    ),
    "AmazonSQSFullAccess": (Grant(("sqs:*",)),),
    "AmazonKinesisFullAccess": (Grant(("kinesis:*",)),),
    "AWSLambda_FullAccess": (
        Grant(("lambda:*", "cloudwatch:*", "logs:*", "states:*", "tag:*", "xray:*", *LOOK)),
    ),
    "SecretsManagerReadWrite": (
        Grant(("secretsmanager:*", "lambda:*", "cloudformation:*", "kms:*", "s3:*", *LOOK)),
    ),
    "AWSTransferLoggingAccess": (Grant(("logs:*",)),),
    "AutoScalingNotificationAccessRole": (
        Grant(("sqs:SendMessage", "sqs:GetQueueUrl", "sns:Publish")),
    ),
    "AmazonRDSEnhancedMonitoringRole": (Grant(("logs:*",)),),
    "AmazonAPIGatewayPushToCloudWatchLogs": (Grant(("logs:*",)),),
    "AmazonEKSClusterPolicy": (
        Grant(("ec2:*", "elasticloadbalancing:*", "autoscaling:*", "kms:*")),
    ),
    "AmazonEKSWorkerNodePolicy": (Grant(("ec2:Describe*", "eks:*", "eks-auth:*")),),
    "AmazonEC2ContainerServiceforEC2Role": (Grant((*PULL, *LOGS[1:], "ecs:*", "ec2:Describe*")),),
    "AWSBackupServiceRolePolicyForBackup": (
        Grant(
            (
                "dynamodb:*",
                "rds:*",
                "ec2:*",
                "elasticfilesystem:*",
                "backup:*",
                "tag:*",
                "kms:*",
                *LOOK,
            )
        ),
    ),
    "AWSElasticBeanstalkWebTier": (
        Grant(("s3:Get*", "s3:List*", "s3:PutObject"), "arn:aws:s3:::elasticbeanstalk-*/*"),
        Grant(("xray:*", "logs:*", "elasticbeanstalk:*")),
    ),
    "AWSElasticBeanstalkWorkerTier": (
        Grant(("s3:Get*", "s3:List*", "s3:PutObject"), "arn:aws:s3:::elasticbeanstalk-*/*"),
        Grant(("xray:*", "logs:*", "elasticbeanstalk:*", "sqs:*", "dynamodb:*", "cloudwatch:*")),
    ),
    "AWSElasticBeanstalkMulticontainerDocker": (Grant(("ecs:*",)),),
    "AmazonSNSFullAccess": (Grant(("sns:*",)),),
}
