"""REL-044: a permission for files that names only the bucket, or the other way around.

Only when nothing else gives the role that permission, and only for buckets in the template.
"""

from collections.abc import Iterator

from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
    negate,
)
from cfn_review.permissions import may, misplaced


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for role in architecture.of_type("AWS::IAM::Role"):
        seen = set()
        for policy, path, need, bucket in misplaced(architecture, role):
            exist = [policy.exists, role.exists, bucket.exists]
            answer = all_of([*exist, negate(may(architecture, role, need))])
            if answer is False or (policy.logical_id, path) in seen:
                continue
            seen.add((policy.logical_id, path))
            if isinstance(answer, Unknown):
                yield CouldNotCheck(policy, path, answer)
                continue
            name = bucket.logical_id
            part = f"{name} itself, not the files in it" if need.objects else f"the files in {name}"
            steps = (
                Evidence(f"this statement is about {part}", policy.line_of(*path, "Resource")),
                Evidence(f"so nothing gives {role.logical_id} {need.action}", role.line),
            )
            yield Problem(policy, path, steps, None if need.objects else Severity.MEDIUM)


RULE = Rule(
    id="REL-044",
    title="Permission that mixes up a bucket and its objects",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The statement looks right and allows nothing: IAM sees a bucket and the files in it "
    "as two different resources. Every request fails with AccessDenied, and nothing warns you "
    "during the deployment.",
    fix="Use the ARN of the bucket for actions about the bucket, such as s3:ListBucket. Add /* "
    "to it for actions about files, such as s3:GetObject and s3:PutObject. A statement with "
    "both kinds of actions needs both. The change replaces nothing.",
    example="""
Statement:
  - Effect: Allow
    Action: s3:ListBucket
    Resource: !GetAtt Reports.Arn
  - Effect: Allow
    Action: s3:PutObject
    Resource: !Sub ${Reports.Arn}/*
""",
    docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/security_iam_service-with-iam.html",
    check=check,
)
