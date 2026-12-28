"""OPS-008: something for CloudFront or an API that is made, but that nothing uses."""

from collections.abc import Iterator

from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
)
from cfn_review.uses import is_named, is_passed_on, users_of

USED_BY = {
    "AWS::CloudFront::ResponseHeadersPolicy": "the headers are never sent",
    "AWS::CloudFront::CachePolicy": "caching doesn't follow it",
    "AWS::CloudFront::OriginRequestPolicy": "requests don't follow it",
    "AWS::CloudFront::OriginAccessControl": "CloudFront doesn't prove who it is",
    "AWS::CloudFront::Function": "it never runs",
    "AWS::WAFv2::WebACL": "it protects nothing",
    "AWS::ApiGateway::Authorizer": "nobody has to log in",
    "AWS::ApiGatewayV2::Authorizer": "nobody has to log in",
}
"""What it means when nothing in the template uses it."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    if architecture.generated:
        return
    for resource in architecture.of_type(*USED_BY):
        name = resource.logical_id
        if (
            is_passed_on(architecture, name)
            or users_of(architecture, name)
            or is_named(architecture, resource, "Name")
        ):
            continue
        answer = all_of([resource.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(resource, (), answer)
        elif answer:
            text = f"nothing uses {name}, so {USED_BY[resource.type]}"
            yield Problem(resource, (), (Evidence(text, resource.line),))


RULE = Rule(
    id="OPS-008",
    title="Resource created but not connected",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="The template looks as if this were in place, but it does nothing. The next reader "
    "trusts it, and nobody looks for the protection that is missing.",
    fix="Connect it: a policy or function belongs in a cache behavior of the distribution, an "
    "authorizer in the methods or routes, a firewall in an association. This changes how "
    "requests are handled, so try it before your users do. If you don't need it, remove it.",
    example="""
DefaultCacheBehavior:
  TargetOriginId: site
  ViewerProtocolPolicy: redirect-to-https
  CachePolicyId: 658327ea-f89d-4fab-a63d-7e88639e58f6
  ResponseHeadersPolicyId: !Ref SecurityHeaders
""",
    docs="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "creating-response-headers-policies.html",
    check=check,
)
