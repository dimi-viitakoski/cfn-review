"""REL-024: a lifecycle rule that deletes the files of a live website.

Only a rule for the whole bucket. One for a folder or a tag is probably meant for old files.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    target_of,
    to_text,
)

RULES = ("LifecycleConfiguration", "Rules")
EXPIRES = ("ExpirationInDays", "ExpirationDate")
LIMITS = ("TagFilters", "ObjectSizeGreaterThan", "ObjectSizeLessThan")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    served = dict(_served(architecture))
    for bucket in architecture.of_type("AWS::S3::Bucket"):
        rules = bucket.get(*RULES)
        if bucket.logical_id not in served or not isinstance(rules, Seq):
            continue
        for number, rule in enumerate(rules):
            answer = all_of([bucket.exists, _deletes_all(rule)])
            path = (*RULES, number)
            if isinstance(answer, Unknown):
                yield CouldNotCheck(bucket, path, answer)
            elif answer:
                text = f"this rule deletes every file in {bucket.logical_id} after a while"
                steps = (served[bucket.logical_id], Evidence(text, bucket.line_of(*path)))
                yield Problem(bucket, path, steps)


def _served(architecture: Architecture) -> Iterator[tuple[str, Evidence]]:
    """The buckets with a website. The start page is the proof: uploads may well expire."""
    for bucket in architecture.of_type("AWS::S3::Bucket"):
        page = ("WebsiteConfiguration", "IndexDocument")
        if bucket.get(*page) is not ABSENT:
            text = f"{bucket.logical_id} is a website"
            yield bucket.logical_id, Evidence(text, bucket.line_of(*page))
    for site in architecture.of_type("AWS::CloudFront::Distribution"):
        origins = site.get("DistributionConfig", "Origins")
        default = site.get("DistributionConfig", "DefaultCacheBehavior", "TargetOriginId")
        if site.get("DistributionConfig", "DefaultRootObject") is ABSENT:
            continue
        for number, origin in enumerate(origins if isinstance(origins, Seq) else ()):
            if not isinstance(origin, Map) or to_text(origin.get("Id")) != to_text(default):
                continue
            name = target_of(origin.get("DomainName"))
            if name is not None:
                path = ("DistributionConfig", "Origins", number)
                text = f"{site.logical_id} shows the files of {name} to visitors"
                yield name, Evidence(text, site.line_of(*path))


def _deletes_all(rule: object) -> Answer:
    if isinstance(rule, Unknown):
        return rule
    if not isinstance(rule, Map) or any(name in rule for name in LIMITS):
        return False
    status, prefix = rule.get("Status", ABSENT), rule.get("Prefix", ABSENT)
    days = [rule.get(name, ABSENT) for name in EXPIRES]
    return all_of(
        [
            status if isinstance(status, Unknown) else to_text(status) == "Enabled",
            prefix if isinstance(prefix, Unknown) else prefix is ABSENT or not to_text(prefix),
            any_of(day if isinstance(day, Unknown) else day is not ABSENT for day in days),
        ]
    )


RULE = Rule(
    id="REL-024",
    title="Lifecycle rule that deletes a live website",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="S3 counts the days from the upload, not from the last visit. A page that you don't upload "
    "again in time disappears, and visitors get an error although nobody changed anything.",
    fix="Remove the expiration of current files from this rule. To save space, let only old "
    "versions expire. Files that are already gone come back only if the bucket keeps versions "
    "and the old one hasn't expired yet; otherwise upload them again.",
    example="""
LifecycleConfiguration:
  Rules:
    - Id: old-versions
      Status: Enabled
      NoncurrentVersionExpiration:
        NoncurrentDays: 30
""",
    docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html",
    check=check,
)
