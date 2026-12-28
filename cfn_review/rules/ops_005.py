"""OPS-005: an alarm that does nothing when it goes off.

Silent when something else reacts to it: a composite alarm, a deployment, an EventBridge rule, or
whoever gets its name from an output.
"""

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
    any_of,
    as_bool,
    negate,
)
from cfn_review.uses import is_named, is_passed_on, texts_in, users_of

ACTIONS = ("AlarmActions", "OKActions", "InsufficientDataActions")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    if architecture.generated or _reacts_to_all(architecture):
        return
    for alarm in architecture.of_type("AWS::CloudWatch::Alarm", "AWS::CloudWatch::CompositeAlarm"):
        name = alarm.logical_id
        if (
            is_passed_on(architecture, name)
            or users_of(architecture, name)
            or is_named(architecture, alarm, "AlarmName")
        ):
            continue
        enabled = alarm.get("ActionsEnabled")
        works: Answer = True if enabled is ABSENT else as_bool(enabled)
        acts = any_of(_has_action(alarm, kind) for kind in ACTIONS)
        answer = all_of([alarm.exists, negate(all_of([works, acts]))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(alarm, ("AlarmActions",), answer)
        elif answer:
            step = Evidence(f"{name} has no action", alarm.line)
            if works is False:
                step = Evidence(f"the actions of {name} are off", alarm.line_of("ActionsEnabled"))
            yield Problem(alarm, ("AlarmActions",), (step,))


def _has_action(alarm: Resource, kind: str) -> Answer:
    actions = alarm.get(kind)
    if isinstance(actions, Unknown):
        return actions
    return bool(len(actions)) if isinstance(actions, Seq) else actions is not ABSENT


def _reacts_to_all(architecture: Architecture) -> bool:
    """An EventBridge rule can catch every alarm, without naming one."""
    return any(
        "aws.cloudwatch" in text
        for rule in architecture.of_type("AWS::Events::Rule")
        for text in texts_in(rule.get("EventPattern"))
    )


RULE = Rule(
    id="OPS-005",
    title="Alarm without a notification",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="The alarm turns red in the console, but nobody gets a message. You learn about the "
    "problem from your users, or never.",
    fix="Send the alarm to an SNS topic with an email subscription, which somebody has to confirm "
    "once. If the alarm is only there to look at, a dashboard is the better place. This doesn't "
    "touch what the alarm watches, and a few emails a month cost nothing.",
    example="""
AlarmActions:
  - !Ref OnCallTopic
""",
    docs="https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-actions.html",
    check=check,
)
