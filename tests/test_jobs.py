# ruff: noqa: E501 - the small template reads better in long lines
"""REL-014 for each service: the role has no right, exactly the right one, or the wrong trust."""

import pytest

from cfn_review.model import Architecture, CouldNotCheck, Problem
from cfn_review.resolve import resolve
from cfn_review.rules.rel_014 import RULE
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

TEMPLATE = """
Resources:
  Files: {Type: "AWS::S3::Bucket", Properties: {BucketName: example-files}}
  Copies: {Type: "AWS::S3::Bucket"}
  Table: {Type: "AWS::DynamoDB::Table", Properties: {Tags: [{Key: Backup, Value: "yes"}]}}
  Queue: {Type: "AWS::SQS::Queue"}
  Topic: {Type: "AWS::SNS::Topic"}
  Stream: {Type: "AWS::Kinesis::Stream"}
  Work: {Type: "AWS::Lambda::Function", Properties: {FunctionName: work}}
  Jobs: {Type: "AWS::Batch::JobQueue", Properties: {JobQueueName: jobs}}
  Build: {Type: "AWS::CodeBuild::Project"}
  Logs: {Type: "AWS::Logs::LogGroup", Properties: {LogGroupName: /example}}
  Images: {Type: "AWS::ECR::Repository"}
  Login: {Type: "AWS::SecretsManager::Secret"}
  Data: {Type: "AWS::RDS::DBCluster", Properties: {ManageMasterUserPassword: true}}
  App:
    Type: AWS::ElasticBeanstalk::ApplicationVersion
    Properties: {SourceBundle: {S3Bucket: !Ref Files, S3Key: app.zip}}
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement: [{Effect: Allow, Principal: {Service: SERVICE.amazonaws.com}, Action: "sts:AssumeRole"}]
      Policies: [{PolicyName: p, PolicyDocument: {Statement: [{Effect: Allow, Action: ACTION, Resource: RESOURCE}]}}]
  Tested:
    Type: TYPE
    Properties: PROPERTIES
"""

ARN = "!GetAtt Role.Arn"
CASES = {
    "schedule": (
        "AWS::Scheduler::Schedule",
        f"{{Target: {{Arn: !GetAtt Work.Arn, RoleArn: {ARN}}}}}",
        "scheduler",
        '"lambda:InvokeFunction"',
        "!GetAtt Work.Arn",
    ),
    "schedule by name": (
        "AWS::Scheduler::Schedule",
        f"{{Target: {{Arn: !GetAtt Jobs.JobQueueArn, RoleArn: {ARN}}}}}",
        "scheduler",
        '"batch:SubmitJob"',
        '"arn:aws:batch:eu-west-1:123456789012:job-queue/jobs"',
    ),
    "rule": (
        "AWS::Events::Rule",
        f"{{Targets: [{{Id: a, Arn: !GetAtt Stream.Arn, RoleArn: {ARN}}}]}}",
        "events",
        '"kinesis:PutRecord"',
        "!GetAtt Stream.Arn",
    ),
    "pipe": (
        "AWS::Pipes::Pipe",
        f"{{Source: !GetAtt Queue.Arn, RoleArn: {ARN}}}",
        "pipes",
        '"sqs:*"',
        "!GetAtt Queue.Arn",
    ),
    "devices": (
        "AWS::IoT::TopicRule",
        f"{{TopicRulePayload: {{Actions: [{{S3: {{BucketName: !Ref Files, RoleArn: {ARN}}}}}]}}}}",
        "iot",
        '"s3:PutObject"',
        '!Sub "${Files.Arn}/*"',
    ),
    "build": (
        "AWS::CodeBuild::Project",
        f"{{ServiceRole: {ARN}, Artifacts: {{Type: S3, Location: example-files}}}}",
        "codebuild",
        '"s3:PutObject"',
        '!Sub "${Files.Arn}/*"',
    ),
    "pipeline": (
        "AWS::CodePipeline::Pipeline",
        f"{{RoleArn: {ARN}, ArtifactStore: {{Type: S3, Location: !Ref Files}}}}",
        "codepipeline",
        '["s3:GetObject", "s3:PutObject"]',
        '!Sub "${Files.Arn}/*"',
    ),
    "flow log": (
        "AWS::EC2::FlowLog",
        f"{{LogGroupName: !Ref Logs, DeliverLogsPermissionArn: {ARN}}}",
        "vpc-flow-logs",
        '"logs:*"',
        "!GetAtt Logs.Arn",
    ),
    "trail": (
        "AWS::CloudTrail::Trail",
        f"{{CloudWatchLogsLogGroupArn: !GetAtt Logs.Arn, CloudWatchLogsRoleArn: {ARN}}}",
        "cloudtrail",
        '"logs:PutLogEvents"',
        '"arn:aws:logs:eu-west-1:123456789012:log-group:/example:*"',
    ),
    "copy to another bucket": (
        "AWS::S3::Bucket",
        "{ReplicationConfiguration: {Role: "
        + ARN
        + ", Rules: [{Destination: {Bucket: !GetAtt Copies.Arn}}]}}",
        "s3",
        '"s3:Replicate*"',
        '!Sub "${Copies.Arn}/*"',
    ),
    "batch servers": (
        "AWS::Batch::ComputeEnvironment",
        f"{{ComputeResources: {{InstanceRole: {ARN}}}}}",
        "ec2",
        '"ecs:*"',
        '"*"',
    ),
    "batch job": (
        "AWS::Batch::JobDefinition",
        "{ContainerProperties: {Image: x, ExecutionRoleArn: "
        + ARN
        + ", Secrets: [{Name: A, ValueFrom: !Ref Login}]}}",
        "ecs-tasks",
        '"secretsmanager:GetSecretValue"',
        "!Ref Login",
    ),
    "beanstalk": (
        "AWS::ElasticBeanstalk::Environment",
        "{VersionLabel: !Ref App, OptionSettings: "
        "[{Namespace: x, OptionName: IamInstanceProfile, Value: !Ref Role}]}",
        "ec2",
        '"s3:Get*"',
        '!Sub "${Files.Arn}/*"',
    ),
    "database proxy": (
        "AWS::RDS::DBProxy",
        f"{{RoleArn: {ARN}, Auth: [{{SecretArn: !GetAtt Data.MasterUserSecret.SecretArn}}]}}",
        "rds",
        '"secretsmanager:GetSecretValue"',
        "!GetAtt Data.MasterUserSecret.SecretArn",
    ),
    "backup by tag": (
        "AWS::Backup::BackupSelection",
        "{BackupSelection: {IamRoleArn: "
        + ARN
        + ', ListOfTags: [{ConditionKey: Backup, ConditionValue: "yes"}]}}',
        "backup",
        '"dynamodb:CreateBackup"',
        '"*"',
    ),
    "file transfer": (
        "AWS::Transfer::User",
        f"{{Role: {ARN}, HomeDirectory: /example-files/in}}",
        "transfer",
        '"s3:PutObject"',
        '!Sub "${Files.Arn}/in/*"',
    ),
    "file transfer with variables": (
        "AWS::Transfer::User",
        f"{{Role: {ARN}, HomeDirectory: !Sub '/${{Files}}/in'}}",
        "transfer",
        '"s3:GetObject"',
        '"arn:aws:s3:::${transfer:HomeDirectory}/*"',
    ),
    "failed events": (
        "AWS::Lambda::Function",
        f"{{Role: {ARN}, DeadLetterConfig: {{TargetArn: !GetAtt Queue.Arn}}}}",
        "lambda",
        '"sqs:SendMessage"',
        "!GetAtt Queue.Arn",
    ),
    "workflow with a table": (
        "AWS::StepFunctions::StateMachine",
        f"{{RoleArn: {ARN}, DefinitionSubstitutions: {{Table: !Ref Table}}}}",
        "states",
        '"dynamodb:UpdateItem"',
        "!GetAtt Table.Arn",
    ),
    "api without a function": (
        "AWS::ApiGateway::Method",
        f"{{Integration: {{Credentials: {ARN}, "
        'Uri: !Sub "arn:aws:apigateway:${AWS::Region}:dynamodb:action/PutItem"}}',
        "apigateway",
        '"dynamodb:PutItem"',
        "!GetAtt Table.Arn",
    ),
    "http api without a function": (
        "AWS::ApiGatewayV2::Integration",
        f"{{CredentialsArn: {ARN}, IntegrationSubtype: SQS-SendMessage}}",
        "apigateway",
        '"sqs:SendMessage"',
        "!GetAtt Queue.Arn",
    ),
}


def build(case: str, service: str = "", action: str = "", resource: str = "") -> Architecture:
    kind, properties, right_service, right_action, right_resource = CASES[case]
    text = TEMPLATE
    for word, value in {
        "SERVICE": service or right_service,
        "ACTION": action or right_action,
        "RESOURCE": resource or right_resource,
        "TYPE": kind,
        "PROPERTIES": properties,
    }.items():
        text = text.replace(word, value)
    template = parse(text)
    return resolve(template, build_scenario(template))


@pytest.mark.parametrize("case", CASES)
def test_with_the_right_action_there_is_nothing_to_report(case: str) -> None:
    found = list(RULE.check(build(case)))
    if "variables" in case:  # IAM fills them in with each request
        assert [type(item) for item in found] == [CouldNotCheck]
    else:
        assert found == []


@pytest.mark.parametrize("case", CASES)
def test_a_role_without_the_action_is_reported(case: str) -> None:
    found = list(RULE.check(build(case, action='"iam:GetUser"')))
    assert found and all(isinstance(item, Problem) for item in found)


@pytest.mark.parametrize("case", CASES)
def test_a_role_for_another_service_is_reported(case: str) -> None:
    found = list(RULE.check(build(case, service="polly")))
    assert found and all("use it" in item.evidence[-1].text for item in found)  # type: ignore[union-attr]


def test_a_pipeline_needs_its_build_to_leave_the_output() -> None:
    text = TEMPLATE.replace("SERVICE", "codebuild").replace("ACTION", '"s3:GetObject"')
    text = text.replace("RESOURCE", '!Sub "${Files.Arn}/*"')
    text = text.replace("Type: TYPE", "Type: AWS::CodePipeline::Pipeline").replace(
        "PROPERTIES",
        "{ArtifactStore: {Location: !Ref Files}, Stages: [{Actions: [{Configuration: {ProjectName: "
        "!Ref Build}, InputArtifacts: [{Name: a}], OutputArtifacts: [{Name: b}]}]}]}",
    )
    text = text.replace(
        '"AWS::CodeBuild::Project"}',
        '"AWS::CodeBuild::Project", Properties: {ServiceRole: !GetAtt Role.Arn}}',
    )
    template = parse(text)
    (found,) = RULE.check(resolve(template, build_scenario(template)))
    assert isinstance(found, Problem)
    assert found.resource.logical_id == "Build"
    assert "s3:PutObject" in found.evidence[-1].text and "GetObject" not in found.evidence[-1].text


def test_a_policy_for_the_files_of_the_folder_only() -> None:
    wrong = build("file transfer", resource='!Sub "${Files.Arn}/other/*"')
    (found,) = RULE.check(wrong)
    assert isinstance(found, Problem) and "`in/`" in found.evidence[0].text
