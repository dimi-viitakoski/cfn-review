"""PERF-004: CloudFront in front of a bucket, with caching switched off for the whole site."""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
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
    target_of,
    to_text,
)

CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
"""The id of the ready-made policy is the same in every account."""
CACHE = ("DistributionConfig", "DefaultCacheBehavior", "CachePolicyId")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for site in architecture.of_type("AWS::CloudFront::Distribution"):
        bucket = _bucket_behind(architecture, site)
        if bucket is None or to_text(site.get(*CACHE)) != CACHING_DISABLED:
            continue
        answer = all_of([site.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(site, CACHE, answer)
        elif answer:
            text = f"nothing from {bucket.logical_id} is cached (CachingDisabled)"
            yield Problem(site, CACHE, (Evidence(text, site.line_of(*CACHE)),))


def _bucket_behind(architecture: Architecture, site: Resource) -> Resource | None:
    wanted = to_text(site.get("DistributionConfig", "DefaultCacheBehavior", "TargetOriginId"))
    origins = site.get("DistributionConfig", "Origins")
    for origin in origins if isinstance(origins, Seq) else ():
        if not isinstance(origin, Map) or to_text(origin.get("Id", ABSENT)) != wanted:
            continue
        domain = origin.get("DomainName", ABSENT)
        links = domain.links if isinstance(domain, Unknown) else (target_of(domain),)
        found = architecture.resources.get((links[0] if links else None) or "")
        if wanted is not None and found is not None and found.type == "AWS::S3::Bucket":
            return found
    return None


RULE = Rule(
    id="PERF-004",
    title="CloudFront with caching turned off",
    pillar=Pillar.PERFORMANCE_EFFICIENCY,
    severity=Severity.LOW,
    why="Every visit goes all the way to the bucket. The site is slower for people far away, "
    "and you pay S3 for each request.",
    fix="Use the ready-made policy CachingOptimized for the site. Visitors may then see an old "
    "file for up to a day: give files a new name when they change, or clear the cache when you "
    "publish. Turn caching off only for the few paths that need it, such as index.html.",
    example="""
DefaultCacheBehavior:
  TargetOriginId: site
  ViewerProtocolPolicy: redirect-to-https
  CachePolicyId: 658327ea-f89d-4fab-a63d-7e88639e58f6
""",
    docs="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "using-managed-cache-policies.html",
    check=check,
)
