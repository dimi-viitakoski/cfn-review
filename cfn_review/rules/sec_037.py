"""SEC-037: CloudFront that talks to its origin in plain text.

The website address of a bucket can't do anything else, so it is left out.
"""

from collections.abc import Iterator
from typing import Any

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
    to_text,
)
from cfn_review.uses import may_mention, texts_in


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for site in architecture.of_type("AWS::CloudFront::Distribution"):
        origins = site.get("DistributionConfig", "Origins")
        for number in range(len(origins) if isinstance(origins, Seq) else 0):
            origin = ("DistributionConfig", "Origins", number)
            path = (*origin, "CustomOriginConfig", "OriginProtocolPolicy")
            policy, domain = site.get(*path), site.get(*origin, "DomainName")
            if _is_website(architecture, domain):
                continue
            plain = policy if isinstance(policy, Unknown) else to_text(policy) == "http-only"
            known = domain if isinstance(domain, Unknown) and not _has_text(domain) else True
            answer = all_of([site.exists, plain, known])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(site, path, answer)
            elif answer:
                text = "CloudFront fetches from this origin over plain HTTP"
                yield Problem(site, path, (Evidence(text, site.line_of(*path)),))


def _has_text(domain: Unknown) -> bool:
    return any(domain.pieces) or any(domain.links)


def _is_website(architecture: Architecture, domain: Any) -> bool:
    """Or may be: whatever comes from a bucket or names its website address."""
    if any("s3-website" in text for text in texts_in(domain)):
        return True
    names = [architecture.resources.get(name) for name in may_mention(domain)]
    return any(item is not None and item.type == "AWS::S3::Bucket" for item in names)


RULE = Rule(
    id="SEC-037",
    title="CloudFront with an unencrypted origin connection",
    pillar=Pillar.SECURITY,
    severity=Severity.MEDIUM,
    why="Visitors see a lock in their browser, but only the first half of the way is "
    "encrypted. Between CloudFront and your server, somebody could read passwords and"
    " cookies, or change the pages.",
    fix="Set OriginProtocolPolicy to https-only. The origin then needs a certificate for its "
    "name, from a public authority: for a load balancer it is free in AWS Certificate Manager. "
    "Add the HTTPS listener first, or visitors get a 502 error.",
    example="""
CustomOriginConfig:
  OriginProtocolPolicy: https-only
  OriginSSLProtocols: [TLSv1.2]
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/"
    "cloudfront-controls.html#cloudfront-9",
    check=check,
)
