"""COST-003: a bucket that keeps every old version of every file."""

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
    to_text,
)

STATUS = ("VersioningConfiguration", "Status")
RULES = ("LifecycleConfiguration", "Rules")
EXPIRES = ("NoncurrentVersionExpiration", "NoncurrentVersionExpirationInDays")
"""The second is the older way to write it."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for bucket in architecture.of_type("AWS::S3::Bucket"):
        versioned = _is(bucket.get(*STATUS), "Enabled")
        answer = all_of([versioned, negate(_expires_old_versions(bucket))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(bucket, STATUS, answer)
        elif answer:
            name = bucket.logical_id
            line = bucket.line_of(*RULES)
            yield Problem(
                bucket,
                STATUS,
                (
                    Evidence(f"{name} keeps old versions of its files", bucket.line_of(*STATUS)),
                    Evidence(f"no lifecycle rule of {name} deletes old versions", line),
                ),
            )


def _expires_old_versions(bucket: Resource) -> Answer:
    rules = bucket.get(*RULES)
    if isinstance(rules, Unknown):
        return rules
    return any_of(_expires(rule) for rule in rules) if isinstance(rules, Seq) else False


def _expires(rule: Any) -> Answer:
    if isinstance(rule, Unknown):
        return rule
    if not isinstance(rule, Map):
        return False
    settings = [rule.get(name, ABSENT) for name in EXPIRES]
    is_set = any_of(s if isinstance(s, Unknown) else s is not ABSENT for s in settings)
    return all_of([_is(rule.get("Status", ABSENT), "Enabled"), is_set])


def _is(value: Any, wanted: str) -> Answer:
    return value if isinstance(value, Unknown) else to_text(value) == wanted


RULE = Rule(
    id="COST-003",
    title="Versioned bucket that keeps old versions forever",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.LOW,
    why="With versioning, S3 keeps the old version of every file that you change or "
    "delete, and you pay for it like for any other file. Without a lifecycle rule, "
    "old versions pile up forever.",
    fix="Add a lifecycle rule that deletes old versions after a number of days. After that time "
    "they can't be restored, so choose one that is long enough to notice a mistake.",
    example="""
LifecycleConfiguration:
  Rules:
    - Id: DeleteOldVersions
      Status: Enabled
      NoncurrentVersionExpiration:
        NoncurrentDays: 30
""",
    docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html",
    check=check,
)
