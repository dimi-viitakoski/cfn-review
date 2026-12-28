"""OPS-001: something important runs here, and no alarm watches anything.

Any alarm counts, except one about the bill: an alarm on the load balancer in front of a group
tells you about the group too. One finding for the whole template.

Functions that only CloudFormation calls are left out: when one fails, the stack update fails too,
so somebody is already looking.
"""

from collections.abc import Iterator

from cfn_review.model import (
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
    target_of,
    to_text,
)
from cfn_review.uses import is_passed_on, users_of

WATCHED = (
    "AWS::Lambda::Function",
    "AWS::RDS::DBInstance",
    "AWS::RDS::DBCluster",
    "AWS::AutoScaling::AutoScalingGroup",
    "AWS::ECS::Service",
)
SHOWN = 5


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    watched = [r for r in architecture.of_type(*WATCHED) if not _is_helper(architecture, r)]
    if not watched:
        return
    certain = [resource for resource in watched if resource.exists is True]
    first = (certain or watched)[0]
    alarms: list[Answer] = [
        all_of([alarm.exists, negate(_is_about_the_bill(alarm))])
        for alarm in architecture.of_type("AWS::CloudWatch::Alarm")
    ]
    if architecture.generated:
        alarms.append(Unknown("some resources are generated at deploy time"))
    alarmed = any_of(alarms)
    if isinstance(alarmed, Unknown):
        yield CouldNotCheck(first, (), alarmed)
    elif not alarmed:
        shown = certain[:SHOWN] or [first]
        steps = [
            Evidence(
                f"no alarm in this template would report a problem with {r.logical_id}", r.line
            )
            for r in shown
        ]
        if len(certain) > SHOWN:
            steps.append(Evidence(f"and {len(certain) - SHOWN} more like these", first.line))
        yield Problem(first, (), tuple(steps))


def _is_about_the_bill(alarm: Resource) -> Answer:
    namespace = alarm.get("Namespace")
    return namespace if isinstance(namespace, Unknown) else to_text(namespace) == "AWS/Billing"


def _is_helper(architecture: Architecture, function: Resource) -> bool:
    """Whether it's a function that only custom resources and macros use."""
    name = function.logical_id
    if function.type != "AWS::Lambda::Function" or is_passed_on(architecture, name):
        return False
    users = [user for user in users_of(architecture, name) if not _only_allows(user)]
    return bool(users) and all(_is_cloudformation(user, name) for user in users)


def _only_allows(user: Resource) -> bool:
    """Permissions and logs belong to the function; they don't call it."""
    if user.type == "AWS::Lambda::Permission":
        return to_text(user.get("Principal")) == "cloudformation.amazonaws.com"
    return user.type.startswith("AWS::IAM::") or user.type == "AWS::Logs::LogGroup"


def _is_cloudformation(user: Resource, function: str) -> bool:
    if user.type.startswith("Custom::") or user.type == "AWS::CloudFormation::CustomResource":
        return target_of(user.get("ServiceToken")) == function
    return user.type == "AWS::CloudFormation::Macro"


RULE = Rule(
    id="OPS-001",
    title="No alarm when something breaks",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="If this stops working at night, nothing in the template tells you. You find out when "
    "somebody complains, and until then it stays broken.",
    fix="Start with one CloudWatch alarm on what matters most, such as failed calls or a "
    "full disk, and send it somewhere you look, for example an SNS topic with your "
    "email address. Each alarm has a small monthly price. If your alarms are in "
    "another template, accept this finding with an exception.",
    example="""
WorkerFails:
  Type: AWS::CloudWatch::Alarm
  Properties:
    Namespace: AWS/Lambda
    MetricName: Errors
    Dimensions:
      - Name: FunctionName
        Value: !Ref Worker
    Statistic: Sum
    Period: 300
    EvaluationPeriods: 1
    Threshold: 1
    ComparisonOperator: GreaterThanOrEqualToThreshold
    TreatMissingData: notBreaching
    AlarmActions:
      - !Ref Alerts
""",
    docs="https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/"
    "ops_workload_observability_create_alerts.html",
    check=check,
)
