"""SEC-014: a web firewall that lets everything through."""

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
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for firewall in architecture.of_type("AWS::WAFv2::WebACL"):
        allows = firewall.get("DefaultAction", "Allow")
        answer = all_of(
            [
                firewall.exists,
                allows if isinstance(allows, Unknown) else allows is not ABSENT,
                _has_no_rules(firewall),
            ]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(firewall, ("Rules",), answer)
        elif answer:
            steps = (
                Evidence(
                    "without a rule, it lets every request in", firewall.line_of("DefaultAction")
                ),
                Evidence(f"{firewall.logical_id} has no rules", firewall.line_of("Rules")),
            )
            yield Problem(firewall, ("Rules",), steps)


def _has_no_rules(firewall: Resource) -> Answer:
    rules = firewall.get("Rules")
    if isinstance(rules, Unknown):
        return rules
    return rules is ABSENT or (isinstance(rules, Seq) and not len(rules))


RULE = Rule(
    id="SEC-014",
    title="Web firewall (WAF) that blocks nothing",
    pillar=Pillar.SECURITY,
    severity=Severity.MEDIUM,
    why="You pay for a firewall every month, and it stops nothing. The template looks "
    "protected, so nobody looks for the gap.",
    fix="Add rules, such as AWS's ready-made core rule set and a limit on requests per "
    "address. Start with Count instead of blocking: it shows which real visitors a "
    "rule would hit. Each rule has a small monthly price.",
    example="""
Rules:
  - Name: core
    Priority: 0
    OverrideAction:
      None: {}
    Statement:
      ManagedRuleGroupStatement:
        VendorName: AWS
        Name: AWSManagedRulesCommonRuleSet
    VisibilityConfig:
      CloudWatchMetricsEnabled: true
      MetricName: core
      SampledRequestsEnabled: true
""",
    docs="https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-default-action.html",
    check=check,
)
