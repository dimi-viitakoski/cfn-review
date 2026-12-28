"""SEC-004: an AWS service may use a queue, topic or bucket, whoever it works for.

For buckets only CloudFront counts: with it, anyone can show the files under their own address.

EventBridge on an SNS topic is left out: AWS doesn't show a source condition for that pair, and
says it isn't supported when the topic is encrypted with KMS, so the advice could stop messages.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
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
    any_of,
    negate,
    to_text,
)
from cfn_review.statements import (
    QUEUE_POLICIES,
    TOPIC_POLICIES,
    has_effect,
    limits,
    part,
    statements_of,
)

BUCKET_POLICY = "AWS::S3::BucketPolicy"
CLOUDFRONT = "cloudfront.amazonaws.com"
SOURCES = {
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:sourceowner",  # the old name, which some services still use with SNS
}


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for policy in architecture.of_type(*QUEUE_POLICIES, *TOPIC_POLICIES, BUCKET_POLICY):
        only = CLOUDFRONT if policy.type == BUCKET_POLICY else None
        skipped = {"events.amazonaws.com"} if policy.type in TOPIC_POLICIES else set()
        statements = statements_of(policy)
        refused = any_of(_refuses_other_sources(statement) for _, statement in statements)
        for path, statement in statements:
            answer = all_of([_lets_service_in(statement, skipped, only), negate(refused)])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(policy, path, answer)
            elif answer:
                text = f"{policy.logical_id} lets an AWS service in without saying for whom"
                yield Problem(policy, path, (Evidence(text, policy.line_of(*path)),))


def _lets_service_in(statement: Any, skipped: set[str], only: str | None) -> Answer:
    return all_of(
        [
            has_effect(statement, "Allow"),
            _names_service(statement, skipped, only),
            negate(_checks_source(statement)),
        ]
    )


def _refuses_other_sources(statement: Any) -> Answer:
    """A Deny with a source condition protects what the other statements allow."""
    return all_of([has_effect(statement, "Deny"), _checks_source(statement)])


def _checks_source(statement: Any) -> Answer:
    return limits(statement, lambda key: key in SOURCES)


def _names_service(statement: Any, skipped: set[str], only: str | None) -> Answer:
    services = part(part(statement, "Principal"), "Service")
    if services is ABSENT:
        return False
    listed = services if isinstance(services, Seq) else [services]
    return any_of(
        service
        if isinstance(service, Unknown)
        else to_text(service) not in skipped and only in (None, to_text(service))
        for service in listed
    )


RULE = Rule(
    id="SEC-004",
    title="Service permission without a source restriction",
    pillar=Pillar.SECURITY,
    severity=Severity.MEDIUM,
    why="The policy trusts an AWS service, but that service works for every AWS customer. Someone "
    "with another account could make it use your queue, topic or bucket if they know its name.",
    fix="Add a condition with aws:SourceArn, or with aws:SourceAccount if more than one "
    "of your resources sends something. A wrong value silently stops the messages, so"
    " test it. Some services support only one of the two.",
    example="""
Condition:
  ArnLike:
    aws:SourceArn: !Ref Orders
""",
    docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html",
    check=check,
)
