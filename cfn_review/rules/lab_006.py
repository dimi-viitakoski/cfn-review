"""LAB-006: what keeps costing money when a Learner Lab session has ended.

The lab stops only servers. One finding for the whole template, as a reminder.
"""

from collections.abc import Iterator

from cfn_review import lab
from cfn_review.model import Architecture, Evidence, Pillar, Problem, Rule, Severity

LASTING = {
    "AWS::EC2::NatGateway": "is a NAT gateway",
    "AWS::RDS::DBInstance": "is a database, which may keep running",
    "AWS::EC2::VPNConnection": "is a VPN connection",
}


def check(architecture: Architecture) -> Iterator[Problem]:
    lasting = [r for r in architecture.of_type(*LASTING) if r.exists is True]
    if lasting:
        steps = [Evidence(f"{r.logical_id} {LASTING[r.type]}", r.line) for r in lasting]
        yield Problem(lasting[0], (), tuple(steps))


RULE = Rule(
    id="LAB-006",
    title="Resource that costs money after the lab session",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.INFO,
    why="When your session ends, the lab stops your servers, but these resources keep "
    "running. If the budget runs out, the account is closed and all your work is "
    "lost. The balance you see can be half a day old.",
    fix="Delete the stack when you finish for the day, and create it again next time. Everything "
    "stored in it is lost, so keep what you need outside the stack, such as a database snapshot.",
    example="""
DeletionPolicy: Snapshot
""",
    docs="https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-pricing.html",
    check=check,
    only_for=lab.PROFILE,
)
