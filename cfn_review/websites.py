"""Buckets behind CloudFront: which address is used, and who may read. Shared by the rules."""

from typing import Any

from cfn_review.model import (
    ABSENT,
    Map,
    Resource,
    Seq,
    Unknown,
    target_of,
    to_text,
)


def website_of(domain: Any) -> str | None:
    """The bucket, when this is its website address and not its normal one."""
    if isinstance(domain, Unknown):
        if any("s3-website" in piece for piece in domain.pieces) and domain.links:
            return domain.links[0]
        return None
    is_website = getattr(domain, "attribute", None) == "WebsiteURL"
    return target_of(domain) if is_website else None


def may_be_public(bucket: Resource, policies: list[Resource]) -> bool:
    if bucket.get("AccessControl") is not ABSENT:
        return True
    return any(_lets_everyone_in(policy.get("PolicyDocument", "Statement")) for policy in policies)


def _lets_everyone_in(statements: Any) -> bool:
    for statement in statements if isinstance(statements, Seq) else (statements,):
        if not isinstance(statement, Map):
            return True  # not known
        who = statement.get("Principal", ABSENT)
        if isinstance(who, Map):
            if not set(who) <= {"Service", "CanonicalUser"}:
                who = who.get("AWS", ABSENT)
            else:
                continue
        if to_text(statement.get("Effect", ABSENT)) == "Deny":
            continue
        if isinstance(who, Unknown) or "*" in (who if isinstance(who, Seq) else (who,)):
            return True
    return False
