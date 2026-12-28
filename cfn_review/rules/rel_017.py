"""REL-017: the policy of a bucket, queue or topic talks about another one."""

from collections.abc import Iterator

from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
)
from cfn_review.permissions import strays


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    # An unknown name is common and harmless here, so it isn't worth a "Could not check".
    for policy, path, targets in strays(architecture):
        names = " and ".join(target.logical_id for target in targets)
        line = policy.line_of(*path, "Resource")
        steps = (
            Evidence(f"{policy.logical_id} is the policy of {names}", policy.line),
            Evidence("this statement is about something else", line),
        )
        yield Problem(policy, (*path, "Resource"), steps)


RULE = Rule(
    id="REL-017",
    title="Policy about the wrong resource",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The policy of a bucket, queue or topic works only for that one. A statement about another "
    "one allows nothing here, so whoever should get in is refused. S3 doesn't even accept such a "
    "policy, and the deployment stops.",
    fix="Point Resource to the resource that the policy belongs to, with !GetAtt or !Ref instead "
    "of a typed name, so it stays right. For the files in a bucket, add /*. If the statement is "
    "meant for the other resource, move it to a policy of its own there.",
    example="""
Bucket: !Ref Website
PolicyDocument:
  Version: "2012-10-17"
  Statement:
    - Effect: Allow
      Principal:
        Service: cloudfront.amazonaws.com
      Action: s3:GetObject
      Resource: !Sub ${Website.Arn}/*
""",
    docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html",
    check=check,
)
