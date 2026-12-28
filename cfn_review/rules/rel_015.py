"""REL-015: a role may use something, but not the key that it's encrypted with.

Only keys in the template. With a key made by AWS, such as `aws/s3`, this can't go wrong inside one
account. A role uses something when a statement names it, or when its service works with it: see
`own_jobs.py`. A policy for everything alone says little.
"""

from collections.abc import Iterator
from typing import NamedTuple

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
    negate,
)
from cfn_review.own_jobs import all_jobs
from cfn_review.permissions import Need, asks_for, key_of, may, role_of

Path = tuple[str | int, ...]


class Kind(NamedTuple):
    key: Path
    """Where the key is given."""
    uses: dict[str, str]
    """What a role does, and what it needs the key for."""


READ, WRITE = "kms:Decrypt", "kms:GenerateDataKey"
KINDS = {
    "AWS::S3::Bucket": Kind(
        (
            "BucketEncryption",
            "ServerSideEncryptionConfiguration",
            0,
            "ServerSideEncryptionByDefault",
            "KMSMasterKeyID",
        ),
        {"s3:GetObject": READ, "s3:PutObject": WRITE},
    ),
    "AWS::DynamoDB::Table": Kind(
        ("SSESpecification", "KMSMasterKeyId"),
        {
            "dynamodb:GetItem": READ,
            "dynamodb:Query": READ,
            "dynamodb:Scan": READ,
            "dynamodb:PutItem": READ,
            "dynamodb:UpdateItem": READ,
        },
    ),
    "AWS::SQS::Queue": Kind(
        ("KmsMasterKeyId",), {"sqs:ReceiveMessage": READ, "sqs:SendMessage": WRITE}
    ),
    "AWS::SNS::Topic": Kind(("KmsMasterKeyId",), {"sns:Publish": WRITE}),
    "AWS::SecretsManager::Secret": Kind(("KmsKeyId",), {"secretsmanager:GetSecretValue": READ}),
    "AWS::Kinesis::Stream": Kind(
        ("StreamEncryption", "KeyId"),
        {"kinesis:GetRecords": READ, "kinesis:PutRecord": WRITE, "kinesis:PutRecords": WRITE},
    ),
    "AWS::RDS::DBInstance": Kind(
        ("MasterUserSecret", "KmsKeyId"), {"secretsmanager:GetSecretValue": READ}
    ),
    "AWS::RDS::DBCluster": Kind(
        ("MasterUserSecret", "KmsKeyId"), {"secretsmanager:GetSecretValue": READ}
    ),
}
BY_BACKUP = {"dynamodb:CreateBackup": READ}
"""AWS Backup reads an encrypted table with the role of the plan."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    seen: set[tuple[str, str]] = set()
    for locked in architecture.of_type(*KINDS):
        kind = KINDS[locked.type]
        key = key_of(architecture, locked.get(*kind.key))
        if key is None:
            continue
        for role in architecture.of_type("AWS::IAM::Role"):
            for result in _for_role(architecture, locked, kind, key, role):
                seen.add((role.logical_id, locked.logical_id))
                yield result
    yield from _for_jobs(architecture, seen)


def _for_role(
    architecture: Architecture, locked: Resource, kind: Kind, key: Resource, role: Resource
) -> Iterator[Problem | CouldNotCheck]:
    """One result for each statement, whatever the number of actions in it."""
    seen = set()
    for action, key_action in kind.uses.items():
        need = Need(action, locked, objects=locked.type == "AWS::S3::Bucket")
        for policy, path in asks_for(architecture, role, need):
            place = (policy.logical_id, path)
            allowed = may(architecture, role, Need(key_action, key))
            exist = [locked.exists, role.exists, key.exists]
            answer = all_of([*exist, negate(allowed)])
            if answer is False or place in seen:
                continue
            seen.add(place)
            if isinstance(answer, Unknown):
                yield CouldNotCheck(policy, path, answer)
                continue
            uses = f"{role.logical_id} may use {locked.logical_id} ({action})"
            steps = (
                Evidence(uses, policy.line_of(*path)),
                Evidence(
                    f"{locked.logical_id} is encrypted with {key.logical_id}",
                    locked.line_of(*kind.key),
                ),
                Evidence(f"nothing gives {role.logical_id} {key_action} for that key", key.line),
            )
            yield Problem(policy, path, steps)


def _for_jobs(
    architecture: Architecture, seen: set[tuple[str, str]]
) -> Iterator[Problem | CouldNotCheck]:
    """What a service works with, for roles whose statements don't name it, such as `s3:*`."""
    for job in all_jobs(architecture):
        role = role_of(architecture, job.role)
        for need in job.needs:
            for one in (need,) if isinstance(need, Need) else need:
                locked = one.target
                if role is None or locked is None or locked.type not in KINDS:
                    continue
                kind = KINDS[locked.type]
                key = key_of(architecture, locked.get(*kind.key))
                key_action = (kind.uses | BY_BACKUP).get(one.action)
                pair = (role.logical_id, locked.logical_id)
                if key is None or key_action is None or pair in seen:
                    continue
                if may(architecture, role, one) is not True:
                    continue  # that comes first, and is another rule's job
                allowed = may(architecture, role, Need(key_action, key))
                exist = [job.resource.exists, locked.exists, role.exists, key.exists]
                answer = all_of([*exist, negate(allowed)])
                if answer is False:
                    continue
                seen.add(pair)
                if isinstance(answer, Unknown):
                    yield CouldNotCheck(job.resource, job.role_path, answer)
                    continue
                steps = (
                    Evidence(job.text, job.resource.line_of(*job.path)),
                    Evidence(
                        f"{locked.logical_id} is encrypted with {key.logical_id}",
                        locked.line_of(*kind.key),
                    ),
                    Evidence(
                        f"nothing gives {role.logical_id} {key_action} for that key", role.line
                    ),
                )
                yield Problem(job.resource, job.role_path, steps)


RULE = Rule(
    id="REL-015",
    title="Role without access to the encryption key",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Every request fails with AccessDenied, although the role seems to have the right "
    "permission. With a key of your own, a role needs two: one for the data and one for the key.",
    fix="Also allow kms:Decrypt for reading, and kms:GenerateDataKey for writing, only for this "
    "key. Do it in the role, or name the role in the key's policy. A key policy without a "
    "statement for the account ignores what the role's own policy says.",
    example="""
PolicyDocument:
  Version: "2012-10-17"
  Statement:
    - Effect: Allow
      Action: s3:GetObject
      Resource: !Sub ${Reports.Arn}/*
    - Effect: Allow
      Action: kms:Decrypt
      Resource: !GetAtt ReportsKey.Arn
""",
    docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html",
    check=check,
)
