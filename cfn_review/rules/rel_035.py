"""REL-035: CloudFront in front of the website address of a bucket that isn't public.

Reported only when the bucket has a policy in the template, and none lets everyone read.
"""

from collections.abc import Iterator

from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
)
from cfn_review.permissions import policies_on
from cfn_review.websites import may_be_public, website_of


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for site in architecture.of_type("AWS::CloudFront::Distribution"):
        origins = site.get("DistributionConfig", "Origins")
        for number in range(len(origins) if isinstance(origins, Seq) else 0):
            path = ("DistributionConfig", "Origins", number, "DomainName")
            bucket = architecture.resources.get(website_of(site.get(*path)) or "")
            if bucket is None or bucket.type != "AWS::S3::Bucket":
                continue
            policies = list(policies_on(architecture, bucket))
            if not policies or may_be_public(bucket, policies):
                continue
            answer = all_of([site.exists, bucket.exists, *(item.exists for item in policies)])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(site, path, answer)
            elif answer:
                name, policy = bucket.logical_id, policies[0]
                steps = (
                    Evidence(f"it uses the website address of {name}", site.line_of(*path)),
                    Evidence(f"{policy.logical_id} doesn't let everyone read", policy.line),
                )
                yield Problem(site, path, steps)


RULE = Rule(
    id="REL-035",
    title="CloudFront with the website endpoint of a private bucket",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Visitors get a 403 error instead of the site. The website address of a bucket answers "
    "only when everyone may read the files. It doesn't know who CloudFront is, so origin "
    "access control has no effect there.",
    fix="Use the normal address of the bucket, with S3OriginConfig and origin access control. "
    "The bucket then stays private. Its website settings no longer apply: set "
    "DefaultRootObject and the error pages in CloudFront. For an index page in each folder you "
    "need a small CloudFront function.",
    example="""
DomainName: !GetAtt SiteBucket.RegionalDomainName
OriginAccessControlId: !GetAtt SiteAccess.Id
S3OriginConfig:
  OriginAccessIdentity: ""
""",
    docs="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "private-content-restricting-access-to-s3.html",
    check=check,
)
