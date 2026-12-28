"""REL-048: a CloudFront site in front of a private bucket that it can't log in to.

Without origin access control, CloudFront is a stranger to S3. A bucket that may be public, or that
code at the edge may sign requests for, is left out.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
    target_of,
    to_text,
)
from cfn_review.permissions import policies_on
from cfn_review.uses import is_passed_on
from cfn_review.websites import may_be_public, website_of

BUCKET = "AWS::S3::Bucket"
LOGIN = (("OriginAccessControlId",), ("S3OriginConfig", "OriginAccessIdentity"))


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for site in architecture.of_type("AWS::CloudFront::Distribution"):
        origins = site.get("DistributionConfig", "Origins")
        if _signs_itself(site.get("DistributionConfig")):
            continue
        for number in range(len(origins) if isinstance(origins, Seq) else 0):
            origin = ("DistributionConfig", "Origins", number)
            path = (*origin, "DomainName")
            domain = site.get(*path)
            bucket = architecture.resources.get(target_of(domain) or "")
            if bucket is None or bucket.type != BUCKET or website_of(domain):
                continue  # REL-035 looks at the website address
            policies = list(policies_on(architecture, bucket))
            if may_be_public(bucket, policies) or bucket.get("OwnershipControls") is not ABSENT:
                continue
            logs_in = any_of(_is_set(site.get(*origin, *name)) for name in LOGIN)
            closed: Answer = True
            if not policies and is_passed_on(architecture, bucket.logical_id):
                closed = Unknown("another stack may add a policy to the bucket")
            answer = all_of([negate(logs_in), closed, site.exists, bucket.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(site, path, answer)
            elif answer:
                yield Problem(site, path, _steps(site, path, bucket, policies))


def _is_set(value: Any) -> Answer:
    return value if isinstance(value, Unknown) else value is not ABSENT and to_text(value) != ""


def _signs_itself(value: Any) -> bool:
    """Whether a function at the edge handles the requests: it can sign them too."""
    if isinstance(value, Map):
        return "LambdaFunctionAssociations" in value or any(map(_signs_itself, value.values()))
    return isinstance(value, Seq) and any(map(_signs_itself, value))


def _steps(
    site: Resource, path: tuple[str | int, ...], bucket: Resource, policies: list[Resource]
) -> tuple[Evidence, ...]:
    name = bucket.logical_id
    text, line = f"{name} is private, because nothing makes it public", bucket.line
    if policies:
        text, line = f"{policies[0].logical_id} doesn't let everyone read", policies[0].line
    return (
        Evidence(f"it reads {name} without origin access control", site.line_of(*path)),
        Evidence(text, line),
    )


RULE = Rule(
    id="REL-048",
    title="CloudFront without access to its private bucket",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Visitors get a 403 error instead of the site. New buckets are private, and without "
    "origin access control CloudFront asks S3 for the files as a stranger.",
    fix="Make an AWS::CloudFront::OriginAccessControl, name it in the origin, and let the "
    "service cloudfront.amazonaws.com do s3:GetObject in the bucket policy, only for this "
    "distribution. The bucket stays private and it costs nothing. Making the bucket public "
    "works too, but then everyone can go around CloudFront.",
    example="""
Origins:
  - Id: site
    DomainName: !GetAtt Files.RegionalDomainName
    OriginAccessControlId: !GetAtt SiteAccess.Id
    S3OriginConfig: {}
""",
    docs="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "http-403-permission-denied.html",
    check=check,
)
