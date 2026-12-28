"""REL-034: a health check that also takes an error for healthy.

A single 401 or 403 isn't reported: it can mean that the page exists, but asks who you are.
"""

import re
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
    to_text,
)

CODES = ("Matcher", "HttpCode")
MISSING = 404
BROKEN = range(500, 600)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for group in architecture.of_type("AWS::ElasticLoadBalancingV2::TargetGroup"):
        codes = to_text(group.get(*CODES)) or ""
        if not _takes_errors(codes):
            continue
        answer = all_of([group.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(group, CODES, answer)
        elif answer:
            text = f"the codes {codes} count as healthy"
            yield Problem(group, CODES, (Evidence(text, group.line_of(*CODES)),))


def _takes_errors(codes: str) -> bool:
    for part in codes.split(","):
        found = re.fullmatch(r"\s*(\d{3})(?:-(\d{3}))?\s*", part)
        if found is None:
            continue
        first, last = int(found[1]), int(found[2] or found[1])
        if first <= MISSING <= last or last in BROKEN:
            return True
    return False


RULE = Rule(
    id="REL-034",
    title="Health check that accepts errors",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="The load balancer keeps sending visitors to a server that answers only with errors. "
    "Nothing replaces it, and a broken new version counts as a good one.",
    fix="Accept only 200, or the few codes that your application really answers with when it "
    "works. First make sure that the page behind HealthCheckPath exists and needs no login. "
    "Otherwise all servers count as broken after this change.",
    example="""
HealthCheckPath: /health
Matcher:
  HttpCode: "200"
""",
    docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/"
    "target-group-health-checks.html",
    check=check,
)
