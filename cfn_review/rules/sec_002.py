"""SEC-002: a security group that lets everyone reach every port.

Critical when a server, database or anything else that answers by itself uses the group. A load
balancer answers only on its listeners, and a VPC endpoint has only private addresses, so then it's
medium. Without a visible user it's high.
"""

from collections.abc import Iterator

from cfn_review.ingress import from_everyone, ingress_rules, open_sources, reaches_every_port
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
from cfn_review.uses import is_passed_on, mentions, users_of

LESS_EXPOSED = {
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "it answers only on its listeners",
    "AWS::ElasticLoadBalancing::LoadBalancer": "it answers only on its listeners",
    "AWS::EC2::VPCEndpoint": "it has only private addresses",
}
GROUP_PARTS = (
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::SecurityGroupIngress",
    "AWS::EC2::SecurityGroupEgress",
)
"""These mention a group without being behind it."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for rule in ingress_rules(architecture):
        if isinstance(rule.entry, Unknown):
            yield CouldNotCheck(rule.resource, rule.path, rule.entry)
            continue
        answer = all_of([from_everyone(rule.entry), reaches_every_port(rule.entry)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(rule.resource, rule.path, answer)
        elif answer:
            text = f"every port accepts traffic from {open_sources(rule.entry)}"
            severity, steps = _behind(architecture, rule.group_id)
            yield Problem(rule.resource, rule.path, (Evidence(text, rule.line), *steps), severity)


def _behind(architecture: Architecture, group: str | None) -> tuple[Severity, list[Evidence]]:
    """How bad it is, judged by what uses the group, with one example."""
    users = [u for u in users_of(architecture, group or "") if u.type not in GROUP_PARTS]
    exposed = [user for user in users if user.type not in LESS_EXPOSED]
    certain = [u for u in exposed if u.exists is True and group in list(mentions(u.properties))]
    if certain:
        name = certain[0].logical_id
        return Severity.CRITICAL, [Evidence(f"{name} uses this security group", certain[0].line)]
    if users and not exposed and not is_passed_on(architecture, group or ""):
        reason = LESS_EXPOSED[users[0].type]
        text = f"only {users[0].logical_id} uses this security group, and {reason}"
        return Severity.MEDIUM, [Evidence(text, users[0].line)]
    return Severity.HIGH, []


RULE = Rule(
    id="SEC-002",
    title="All traffic open to the internet",
    pillar=Pillar.SECURITY,
    severity=Severity.CRITICAL,
    why="Anyone on the internet can try every service on a machine that uses this "
    "security group and has a public address, even the ones nobody meant to publish, "
    "such as remote login or a database.",
    fix="Open only the ports that visitors need, usually 443. CloudFormation removes the old "
    "rule before it adds the new one, so connections may be interrupted briefly, and anything "
    "that uses another port stops working.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 443
    ToPort: 443
    CidrIp: 0.0.0.0/0
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-18",
    check=check,
)
