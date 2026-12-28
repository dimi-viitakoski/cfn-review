"""OPS-007: an alarm on a log that can never go off.

- The alarm and the filter that counts for it use different names.
- The filter looks for events of CloudTrail in a log group that no trail writes to.
- The filter looks for `root`, but CloudTrail writes `Root`.
"""

import re
from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    target_of,
    to_text,
)

FILTER = "AWS::Logs::MetricFilter"
OF_A_TRAIL = re.compile(r"\$\.(eventName|eventSource|userIdentity)\b")
SMALL_ROOT = re.compile(r"userIdentity\.type\s*=\s*\"?root\b")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    if architecture.generated:
        return
    for resource, path, steps in (*_alarms(architecture), *_filters(architecture)):
        if isinstance(resource.exists, Unknown):
            yield CouldNotCheck(resource, path, resource.exists)
        elif resource.exists:
            yield Problem(resource, path, steps)


Found = tuple[Resource, tuple[str, ...], tuple[Evidence, ...]]


def _alarms(architecture: Architecture) -> Iterator[Found]:
    counted: dict[str, list[tuple[str, Resource]]] = {}
    for item in architecture.of_type(FILTER):
        entries = item.get("MetricTransformations")
        for entry in entries if isinstance(entries, Seq) else ():
            name = to_text(entry.get("MetricName", ABSENT)) if isinstance(entry, Map) else None
            space = to_text(entry.get("MetricNamespace", ABSENT)) if name else None
            if name is None or space is None:
                return  # one of them may be the one that the alarm means
            counted.setdefault(name, []).append((space, item))
    for alarm in architecture.of_type("AWS::CloudWatch::Alarm"):
        name, space = to_text(alarm.get("MetricName")), to_text(alarm.get("Namespace"))
        filters = counted.get(name or "", [])
        if space is None or not filters or space in (other for other, _ in filters):
            continue
        other, item = filters[0]
        steps = (
            Evidence(f"{alarm.logical_id} watches `{space}`", alarm.line_of("Namespace")),
            Evidence(f"{item.logical_id} writes its count to `{other}`", item.line),
        )
        yield alarm, ("Namespace",), steps


def _filters(architecture: Architecture) -> Iterator[Found]:
    trails = architecture.of_type("AWS::CloudTrail::Trail")
    written = [target_of(trail.get("CloudWatchLogsLogGroupArn")) for trail in trails]
    for item in architecture.of_type(FILTER):
        pattern, group = (
            to_text(item.get("FilterPattern")) or "",
            target_of(item.get("LogGroupName")),
        )
        if SMALL_ROOT.search(pattern):
            text = "it looks for `root`, but CloudTrail writes `Root`"
            path = ("FilterPattern",)
            yield item, path, (Evidence(text, item.line_of(*path)),)
        elif OF_A_TRAIL.search(pattern) and group and any(written) and group not in written:
            path = ("LogGroupName",)
            place = next(place for place in written if place)
            steps = (
                Evidence(f"it reads {group}", item.line_of(*path)),
                Evidence(f"the trail writes to {place}", architecture.resources[place].line),
            )
            yield item, path, steps


RULE = Rule(
    id="OPS-007",
    title="Log alarm that can never trigger",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="The alarm looks ready, but what it waits for never arrives. Nobody notices, because a "
    "quiet alarm looks like good news.",
    fix="Give the alarm exactly the names that the filter writes to, including capital "
    "letters, and let the filter read the log group of the trail. Then test it once: "
    "do what it should catch, and see whether the alarm goes off.",
    example="""
MetricTransformations:
  - MetricNamespace: Example/Audit
    MetricName: RootLogin
    MetricValue: "1"
""",
    docs="https://docs.aws.amazon.com/awscloudtrail/latest/userguide/"
    "cloudwatch-alarms-for-cloudtrail.html",
    check=check,
)
