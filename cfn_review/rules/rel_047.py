"""REL-047: a CloudFront distribution with a domain of its own, but no certificate for it."""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    negate,
)

OWN = ("AcmCertificateArn", "IamCertificateId")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    path = ("DistributionConfig", "Aliases")
    for distribution in architecture.of_type("AWS::CloudFront::Distribution"):
        names = distribution.get(*path)
        named: Answer = (
            names if isinstance(names, Unknown) else isinstance(names, Seq) and len(names) > 0
        )
        answer = all_of([named, negate(_has_certificate(distribution))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(distribution, path, answer)
        elif answer:
            certificate = ("DistributionConfig", "ViewerCertificate")
            steps = (
                Evidence("it answers to a domain of its own", distribution.line_of(*path)),
                Evidence(
                    "it has only the certificate for *.cloudfront.net",
                    distribution.line_of(*certificate),
                ),
            )
            yield Problem(distribution, path, steps)


def _has_certificate(distribution: Resource) -> Answer:
    settings = distribution.get("DistributionConfig", "ViewerCertificate")
    if isinstance(settings, Unknown):
        return settings
    for name in OWN:
        value = distribution.get("DistributionConfig", "ViewerCertificate", name)
        if value is not ABSENT:
            # Where it comes from doesn't matter, only whether one is written.
            return True
    return False


RULE = Rule(
    id="REL-047",
    title="CloudFront domain without a certificate",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The deployment fails: CloudFront accepts a domain of your own only together with a "
    "certificate for that domain. Its default certificate covers only the address that ends in "
    "cloudfront.net.",
    fix="Request a certificate for the domain in AWS Certificate Manager and refer to it. It "
    "is free, but it must be in us-east-1, whatever region the stack is in, and you must prove "
    "that the domain is yours. Without a domain of your own, remove Aliases.",
    example="""
Aliases: [www.example.com]
ViewerCertificate:
  AcmCertificateArn: !Ref CertificateArn
  SslSupportMethod: sni-only
  MinimumProtocolVersion: TLSv1.2_2021
""",
    docs="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html",
    check=check,
)
