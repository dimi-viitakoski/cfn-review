"""What a role may do. One small template for each question."""

from typing import Any

import pytest

from cfn_review.model import Architecture, Unknown
from cfn_review.permissions import Need, lets_in, may
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

TEMPLATE = """
Parameters:
  Unset: {{Type: String}}
Resources:
  Files: {{Type: "AWS::S3::Bucket", Properties: {{BucketName: example-files}}}}
  Others: {{Type: "AWS::S3::Bucket"}}
  Table: {{Type: "AWS::DynamoDB::Table"}}
  Jobs: {{Type: "AWS::SQS::Queue"}}
  Work: {{Type: "AWS::Lambda::Function"}}
  Live: {{Type: "AWS::Lambda::Alias", Properties: {{FunctionName: !Ref Work}}}}
  Key: {{Type: "AWS::KMS::Key", Properties: {{{key}}}}}
  Role:
    Type: AWS::IAM::Role
    Properties:
      {role}
  {more}
"""
READ = Need("s3:GetObject", objects=True)
"""The target is filled in by `ask`."""


def build(role: str, more: str = "", key: str = "") -> Architecture:
    template = parse(TEMPLATE.format(role=role, more=more, key=key))
    return resolve(template, build_scenario(template))


def ask(architecture: Architecture, need: Need, target: str = "Files") -> Any:
    resources = architecture.resources
    answer = may(architecture, resources["Role"], need._replace(target=resources[target]))
    return "unknown" if isinstance(answer, Unknown) else answer


def allow(action: str, resource: str, rest: str = "") -> str:
    statement = f"{{Effect: Allow, Action: {action}, Resource: {resource}{rest}}}"
    return f"Policies: [{{PolicyName: p, PolicyDocument: {{Statement: [{statement}]}}}}]"


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        ('"*"', True),
        ('!Sub "${Files.Arn}/*"', True),
        ('!Sub "${Files.Arn}/reports/*"', True),
        ('!Sub "arn:aws:s3:::${Files}/*"', True),
        ('!Sub "arn:${AWS::Partition}:s3:::${Files}/*"', True),
        ('!Join ["", ["arn:aws:s3:::", !Ref Files, "/*"]]', True),
        ("arn:aws:s3:::example-files/*", True),
        ('"arn:aws:s3:::*"', True),
        ('"arn:aws:s3:::example-*"', True),
        ("!GetAtt Files.Arn", False),  # the bucket, not the files in it
        ("arn:aws:s3:::example-files", False),
        ('!Sub "${Others.Arn}/*"', False),
        ("arn:aws:s3:::something-else/*", False),
        ('"arn:aws:sqs:eu-west-1:123456789012:*"', False),
        ("!Ref Unset", "unknown"),
        ('!Sub "arn:aws:s3:::${Unset}/*"', "unknown"),
        ('!Sub "arn:aws:s3:::other-${Unset}/*"', False),
        ('!Sub "arn:aws:s3:::example-${Unset}/*"', "unknown"),
    ],
)
def test_which_files_a_policy_means(resource: str, expected: Any) -> None:
    assert ask(build(allow("s3:GetObject", resource)), READ) == expected


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("s3:GetObject", True),
        ("S3:getobject", True),
        ('"s3:Get*"', True),
        ('"s3:*"', True),
        ('"*"', True),
        ("[s3:PutObject, s3:GetObject]", True),
        ("s3:PutObject", False),
        ('"sqs:*"', False),
        ("!Ref Unset", "unknown"),
    ],
)
def test_which_actions_a_policy_means(action: str, expected: Any) -> None:
    assert ask(build(allow(action, '"*"')), READ) == expected


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("Path: /", False),
        ("ManagedPolicyArns: [arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess]", True),
        (
            'ManagedPolicyArns: [!Sub "arn:${AWS::Partition}:iam::aws:policy/AmazonS3FullAccess"]',
            True,
        ),
        ("ManagedPolicyArns: [arn:aws:iam::aws:policy/AmazonSQSFullAccess]", False),
        ("ManagedPolicyArns: [arn:aws:iam::aws:policy/SomethingNew]", "unknown"),
        ("ManagedPolicyArns: [arn:aws:iam::123456789012:policy/example]", "unknown"),
        ("ManagedPolicyArns: !Ref Unset", "unknown"),
        ("ManagedPolicyArns: [!Ref Unset]", "unknown"),
        ("Policies: !Ref Unset", "unknown"),
        (allow("s3:GetObject", '"*"', ", Condition: {Bool: {a: b}}"), True),
        (allow("s3:GetObject", '"*"') + "\n      PermissionsBoundary: arn:x", "unknown"),
        (allow("s3:PutObject", '"*"') + "\n      PermissionsBoundary: arn:x", False),
    ],
)
def test_where_a_role_gets_its_rights(role: str, expected: Any) -> None:
    assert ask(build(role), READ) == expected


STATEMENT = '{Effect: %s, %s: s3:GetObject, Resource: "*"}'


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        ([("Allow", "Action"), ("Deny", "Action")], False),
        ([("Allow", "Action"), ("Deny", "NotAction")], True),
        ([("Allow", "NotAction")], False),
    ],
)
def test_a_deny_wins(statements: list[tuple[str, str]], expected: Any) -> None:
    text = ", ".join(STATEMENT % one for one in statements)
    role = f"Policies: [{{PolicyDocument: {{Statement: [{text}]}}}}]"
    assert ask(build(role), READ) == expected


ATTACHED = """More:
    Type: AWS::IAM::%s
    Properties:
      %s
      PolicyDocument: {Statement: {Effect: Allow, Action: "s3:*", Resource: "*"}}"""


@pytest.mark.parametrize(
    ("kind", "names", "expected"),
    [
        ("Policy", "Roles: [!Ref Role]", True),
        ("ManagedPolicy", "Roles: [!Ref Role]", True),
        ("RolePolicy", "RoleName: !Ref Role", True),
        ("Policy", "Roles: [!Ref Unset]", "unknown"),
        ("Policy", "Roles: [other]", False),
        ("Policy", "Users: [someone]", False),
    ],
)
def test_a_policy_of_its_own(kind: str, names: str, expected: Any) -> None:
    assert ask(build("Path: /", ATTACHED % (kind, names)), READ) == expected


def test_a_deny_with_a_condition_may_not_apply() -> None:
    deny = '{Effect: Deny, Action: "*", Resource: "*", Condition: {Bool: {a: b}}}'
    allowed = STATEMENT % ("Allow", "Action")
    role = f"Policies: [{{PolicyDocument: {{Statement: [{allowed}, {deny}]}}}}]"
    assert ask(build(role), READ) == "unknown"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("!Ref Role", "unknown"),
        ("!Sub 'x-${Role}'", "unknown"),
        # Adding a policy to it takes the name.
        ("!GetAtt Role.Arn", False),
        ("{'Fn::GetAtt': [Role, Arn]}", False),
        ("!Sub '${Role.Arn}'", False),
        ("!Join ['', [!GetAtt Role.Arn, !Ref Role]]", "unknown"),
    ],
)
def test_a_role_that_an_output_hands_on_may_get_more_rights(value: str, expected: Any) -> None:
    text = TEMPLATE.format(role="Path: /", more="", key="")
    template = parse(text + f"\nOutputs:\n  R: {{Value: {value}}}\n")
    assert ask(resolve(template, build_scenario(template)), READ) == expected


@pytest.mark.parametrize(
    ("value", "expected"), [("!Ref Role", "unknown"), ("!GetAtt Role.Arn", False)]
)
def test_a_role_that_a_parameter_hands_on_may_get_more_rights(value: str, expected: Any) -> None:
    more = f"Kept: {{Type: AWS::SSM::Parameter, Properties: {{Value: {value}}}}}"
    assert ask(build("Path: /", more), READ) == expected


BUCKET_POLICY = """Door:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: !Ref Files
      PolicyDocument:
        Statement: {Effect: Allow, Principal: %s, Action: "s3:*", Resource: "*"}"""


@pytest.mark.parametrize(
    ("principal", "expected"),
    [
        ("{AWS: !GetAtt Role.Arn}", True),
        ("{AWS: [!GetAtt Role.Arn]}", True),
        ('"*"', True),
        ("{Service: config.amazonaws.com}", False),
        ('{AWS: !Sub "arn:aws:iam::${AWS::AccountId}:root"}', False),
        ("{AWS: arn:aws:iam::123456789012:role/example}", "unknown"),
        ("{AWS: !Ref Unset}", "unknown"),
    ],
)
def test_the_bucket_may_let_the_role_in(principal: str, expected: Any) -> None:
    assert ask(build("Path: /", BUCKET_POLICY % principal), READ) == expected


ACCOUNT = '{AWS: !Sub "arn:aws:iam::${AWS::AccountId}:root"}'
KEY = 'KeyPolicy: {Statement: [{Effect: Allow, Principal: %s, Action: %s, Resource: "*"}]}'


@pytest.mark.parametrize(
    ("key", "role", "expected"),
    [
        ("", "Path: /", False),
        ("", allow("kms:Decrypt", "!GetAtt Key.Arn"), True),
        (KEY % (ACCOUNT, '"kms:*"'), "Path: /", False),
        (KEY % (ACCOUNT, '"kms:*"'), allow("kms:Decrypt", "!GetAtt Key.Arn"), True),
        (KEY % ("{AWS: !GetAtt Role.Arn}", "kms:Decrypt"), "Path: /", True),
        # Without the account in the key's policy, the role's own policy has no effect.
        (KEY % ("{Service: s3.amazonaws.com}", '"kms:*"'), allow("kms:Decrypt", '"*"'), False),
    ],
)
def test_a_key_decides_with_its_own_policy(key: str, role: str, expected: Any) -> None:
    assert ask(build(role, key=key), Need("kms:Decrypt"), "Key") == expected


@pytest.mark.parametrize(
    ("resource", "target", "action", "expected"),
    [
        ("!GetAtt Table.Arn", "Table", "dynamodb:GetItem", True),
        ('!Sub "${Table.Arn}/index/*"', "Table", "dynamodb:GetItem", "unknown"),
        ('"arn:aws:dynamodb:*:*:table/*"', "Table", "dynamodb:GetItem", True),
        ("arn:aws:dynamodb:eu-west-1:123456789012:table/x", "Table", "dynamodb:GetItem", "unknown"),
        ("!GetAtt Jobs.Arn", "Table", "dynamodb:GetItem", False),
        ("!GetAtt Jobs.Arn", "Jobs", "sqs:ReceiveMessage", True),
        ("!Ref Jobs", "Jobs", "sqs:ReceiveMessage", "unknown"),  # an address, not an ARN
    ],
)
def test_other_kinds_of_resources(resource: str, target: str, action: str, expected: Any) -> None:
    assert ask(build(allow(action, resource)), Need(action), target) == expected


@pytest.mark.parametrize(("resource", "expected"), [('"*"', True), ("!GetAtt Files.Arn", False)])
def test_an_action_that_is_about_nothing_in_particular(resource: str, expected: Any) -> None:
    found = build(allow("ecr:GetAuthorizationToken", resource))
    assert may(found, found.resources["Role"], Need("ecr:GetAuthorizationToken")) == expected


@pytest.mark.parametrize(
    ("principal", "expected"),
    [
        ("{Service: lambda.amazonaws.com}", True),
        ("{Service: [ec2.amazonaws.com, lambda.amazonaws.com]}", True),
        ("{Service: ec2.amazonaws.com}", False),
        ('{AWS: "arn:aws:iam::123456789012:root"}', False),
        ("{Service: !Ref Unset}", "unknown"),
        ('"*"', True),
        ('{AWS: "*"}', True),
        ('"*", Condition: {StringEquals: {"aws:PrincipalOrgID": o-1}}', "unknown"),
        ("{Service: lambda.amazonaws.com}, Action: sts:TagSession", False),
        ("{Service: lambda.amazonaws.com}, Action: [sts:TagSession, 'sts:*']", True),
    ],
)
def test_who_may_use_a_role(principal: str, expected: Any) -> None:
    action = "" if "Action" in principal else ", Action: sts:AssumeRole"
    trust = f"{{Effect: Allow, Principal: {principal}{action}}}"
    found = build(f"AssumeRolePolicyDocument: {{Statement: [{trust}]}}")
    answer = lets_in(found.resources["Role"], "lambda.amazonaws.com")
    assert ("unknown" if isinstance(answer, Unknown) else answer) == expected


@pytest.mark.parametrize(
    ("kind", "action"),
    [
        ("AWS::EFS::FileSystem", "elasticfilesystem:Backup"),
        ("AWS::StepFunctions::StateMachine", "states:StartExecution"),
        ("AWS::DynamoDB::Table", "dynamodb:CreateBackup"),
    ],
)
def test_a_service_can_have_another_name_in_iam(kind: str, action: str) -> None:
    more = f"Own: {{Type: {kind}}}"
    architecture = build(allow(action, "!GetAtt Own.Arn"), more)
    role = architecture.resources["Role"]
    assert may(architecture, role, Need(action)) is True
    assert may(architecture, role, Need("ec2:CreateSnapshot")) is False
