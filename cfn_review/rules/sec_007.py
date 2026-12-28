"""SEC-007: a bucket, queue, topic or function that everyone may use.

S3 has a second lock, Block Public Access, which is on for new buckets. With it the policy isn't
dangerous, but the deployment fails, which is high as well.

Other resources that carry a policy are in `CARRIED`. Keys, images and roles are left to checkov.
A search domain with fine-grained access control isn't reported: there, AWS recommends an open
policy, because the domain asks for a login itself.

Low for a website bucket that is public on purpose: unlocked in the template, and only for reading.
A function with its own address (a function URL) is left to checkov, which looks at the address.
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
    as_bool,
    negate,
    target_of,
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
NOT_LIMITING = {"aws:securetransport", "s3:tlsversion"}
"""Conditions on how somebody connects, not on who it is. So are those on the `x-amz-` headers."""
CALLER = ("SourceArn", "SourceAccount", "PrincipalOrgID", "EventSourceToken")
BY_ADDRESS = ("FunctionUrlAuthType", "InvokedViaFunctionUrl")
CARRIED: dict[str, tuple[tuple[str, ...], str]] = {
    "AWS::Backup::BackupVault": (("AccessPolicy", "Statement"), "work with its backups"),
    "AWS::OpenSearchService::Domain": (("AccessPolicies", "Statement"), "use the search domain"),
    "AWS::Elasticsearch::Domain": (("AccessPolicies", "Statement"), "use the search domain"),
    "AWS::SecretsManager::ResourcePolicy": (("ResourcePolicy", "Statement"), "use the secret"),
    "AWS::DynamoDB::Table": (("ResourcePolicy", "PolicyDocument", "Statement"), "use the table"),
    "AWS::Kinesis::ResourcePolicy": (("ResourcePolicy", "Statement"), "use the stream"),
    "AWS::S3::AccessPoint": (("Policy", "Statement"), "use the access point"),
    "AWS::Events::EventBusPolicy": (("Statement",), "send events"),
}
"""Where each type has its statements, and what everyone may do then."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    yield from _policies(architecture)
    yield from _functions(architecture)
    yield from _carried(architecture)


def _carried(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for resource in architecture.of_type(*CARRIED):
        path, may = CARRIED[resource.type]
        value = resource.get(*path)
        places: list[tuple[tuple[str | int, ...], Any]] = (
            [((*path, number), item) for number, item in enumerate(value)]
            if isinstance(value, Seq)
            else [(path, value)]
        )
        limited = any_of(
            [_has_own_login(resource), *(_refuses_others(statement) for _, statement in places)]
        )
        for place, statement in places:
            answer = all_of([resource.exists, _lets_everyone_in(statement), negate(limited)])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(resource, place, answer)
            elif answer:
                text = f"{resource.logical_id} lets everyone {may}, with no condition on who it is"
                steps = [Evidence(text, resource.line_of(*place))]
                severity = None
                if resource.get("VPCOptions") is not ABSENT:
                    text = "it's inside a VPC, so only what is in there can try"
                    steps.append(Evidence(text, resource.line_of("VPCOptions")))
                    severity = Severity.MEDIUM
                yield Problem(resource, place, tuple(steps), severity)


def _has_own_login(resource: Resource) -> Answer:
    """A search domain with fine-grained access control asks for a login itself."""
    value = resource.get("AdvancedSecurityOptions", "Enabled")
    return False if value is ABSENT else as_bool(value)


def _functions(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    path = ("Principal",)
    for permission in architecture.of_type("AWS::Lambda::Permission"):
        if any(permission.get(name) is not ABSENT for name in (*CALLER, *BY_ADDRESS)):
            continue
        answer = all_of([permission.exists, _is_star(permission.get(*path))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(permission, path, answer)
        elif answer:
            text = f"{permission.logical_id} lets every AWS account call the function"
            yield Problem(permission, path, (Evidence(text, permission.line_of(*path)),))


def _policies(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    buckets = {bucket.logical_id: bucket for bucket in architecture.of_type("AWS::S3::Bucket")}
    for policy in architecture.of_type(BUCKET_POLICY, *QUEUE_POLICIES, *TOPIC_POLICIES):
        bucket = None
        if policy.type == BUCKET_POLICY:
            bucket = buckets.get(target_of(policy.get("Bucket")) or "")
        statements = statements_of(policy)
        limited = any_of([_refuses_others(s) for _, s in statements] + [_is_restricted(bucket)])
        for path, statement in statements:
            answer = all_of([_lets_everyone_in(statement), negate(limited)])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(policy, path, answer)
            elif answer:
                text = f"{policy.logical_id} allows everyone, with no condition on who it is"
                steps = [Evidence(text, policy.line_of(*path)), *_refusal(bucket)]
                severity = None
                if bucket and _is_public_website(bucket) is True and _only_reads(statement):
                    text = "it's a website, unlocked in the template, and everyone can only read"
                    steps.append(Evidence(text, bucket.line_of("WebsiteConfiguration")))
                    severity = Severity.LOW
                yield Problem(policy, path, tuple(steps), severity)


def _lets_everyone_in(statement: Any) -> Answer:
    return all_of(
        [
            has_effect(statement, "Allow"),
            any_of([_is_everyone(part(statement, "Principal")), _names_exceptions(statement)]),
            negate(_limits_who(statement)),
        ]
    )


def _refuses_others(statement: Any) -> Answer:
    """A Deny with a condition on who it is protects what the other statements allow."""
    always = part(statement, "Condition") is ABSENT
    limited = any_of([_limits_who(statement), always and _names_exceptions(statement)])
    return all_of([has_effect(statement, "Deny"), limited])


def _names_exceptions(statement: Any) -> Answer:
    """`NotPrincipal` means everyone but these."""
    return isinstance(statement, Map) and "NotPrincipal" in statement


def _limits_who(statement: Any) -> Answer:
    return limits(
        statement, lambda key: key not in NOT_LIMITING and not key.startswith("s3:x-amz-")
    )


def _is_everyone(principal: Any) -> Answer:
    """Either `"*"` or `{AWS: "*"}`, which mean the same in a resource policy."""
    accounts = part(principal, "AWS")
    value = principal if accounts is ABSENT else accounts
    listed = value if isinstance(value, Seq) else [value]
    return any_of(_is_star(item) for item in listed)


def _is_star(principal: Any) -> Answer:
    if isinstance(principal, Unknown):
        known = "".join(principal.pieces)  # `arn:${AWS::Partition}:...` can't become "*"
        return principal if known in ("", "*") else False
    return to_text(principal) == "*"


# --- the second lock of a bucket ----------------------------------------------------------


def _is_restricted(bucket: Resource | None) -> Answer:
    """The policy is accepted, but S3 lets only the bucket's own account in."""
    if bucket is None:
        return False
    restrict = _setting(bucket, "RestrictPublicBuckets")
    refuse = _setting(bucket, "BlockPublicPolicy")
    return all_of([restrict, negate(refuse)])


def _refusal(bucket: Resource | None) -> list[Evidence]:
    if bucket is None:
        return []
    name = "PublicAccessBlockConfiguration"
    if bucket.get(name) is ABSENT:
        text = "S3 refuses public policies on new buckets by default, so the deployment fails"
        return [Evidence(f"{bucket.logical_id}: {text}", bucket.line)]
    if _setting(bucket, "BlockPublicPolicy") is True:
        text = f"{bucket.logical_id} refuses public policies, so the deployment fails"
        return [Evidence(text, bucket.line_of(name, "BlockPublicPolicy"))]
    return []


def _is_public_website(bucket: Resource) -> Answer:
    if bucket.get("WebsiteConfiguration") is ABSENT:
        return False
    lock = bucket.get("PublicAccessBlockConfiguration", "BlockPublicPolicy")
    return False if lock is ABSENT else negate(as_bool(lock))


def _only_reads(statement: Any) -> bool:
    actions = part(statement, "Action")
    listed = actions if isinstance(actions, Seq) else [actions]
    return all((to_text(action) or "").lower() == "s3:getobject" for action in listed)


def _setting(bucket: Resource, name: str) -> Answer:
    value = bucket.get("PublicAccessBlockConfiguration", name)
    return False if value is ABSENT else as_bool(value)


RULE = Rule(
    id="SEC-007",
    title="Resource policy open to everyone",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="Anyone with an AWS account, and for a bucket often anyone at all, can do what "
    "this policy allows. They might read your files, or fill your queue with messages"
    " that you pay for.",
    fix="Name the account or role that needs access, or add a condition such as aws:SourceArn or "
    "aws:PrincipalOrgID. Everyone else loses access at once. For a public website, put CloudFront "
    "in front of a private bucket. If the bucket must be public, accept this finding with an "
    "exception.",
    example="""
Principal:
  AWS: arn:aws:iam::123456789012:root
""",
    docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/"
    "access-control-block-public-access.html",
    check=check,
)
