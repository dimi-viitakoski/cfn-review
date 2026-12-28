"""COST-002: the logs of a function are never deleted.

Lambda creates a missing log group by itself, and then it keeps everything.
"""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field

from cfn_review.lambdas import Functions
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
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
    target_of,
    to_text,
)

PREFIX = "/aws/lambda/"
GROUPS = ("AWS::Logs::LogGroup", "Custom::LogRetention")
"""The second is how the AWS CDK sets the retention of a group that Lambda created."""


@dataclass
class LogGroups:
    by_id: dict[str, Resource]
    by_name: dict[str, list[Resource]] = field(default_factory=lambda: defaultdict(list))
    by_function: dict[str, list[Resource]] = field(default_factory=lambda: defaultdict(list))
    """Named after a function with a link, as in `/aws/lambda/${Function}`."""
    loose: list[Answer] = field(default_factory=list)
    """Reasons why any function's group may be in the template."""
    has_lambda_names: bool = False


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    functions = Functions(architecture)
    groups = _find_groups(architecture, functions)
    for name, function in functions.all.items():
        chosen = function.get("LoggingConfig", "LogGroup")
        found = _own_groups(function, groups) if chosen is ABSENT else _chosen(chosen, groups)
        if isinstance(found, Unknown):
            yield CouldNotCheck(function, (), found)
            continue
        loose = groups.loose if chosen is ABSENT else []
        limited = any_of([*(all_of([g.exists, _expires(g)]) for g in found), *loose])
        if isinstance(limited, Unknown):
            yield CouldNotCheck(function, (), limited)
        elif negate(limited) is True:
            existing = [group for group in found if group.exists is True]
            if existing:
                text = f"its log group {existing[0].logical_id} has no RetentionInDays"
                step = Evidence(text, existing[0].line)
            else:
                step = Evidence(f"this template has no log group for {name}", function.line)
            yield Problem(function, (), (step,))


def _find_groups(architecture: Architecture, functions: Functions) -> LogGroups:
    groups = LogGroups({group.logical_id: group for group in architecture.of_type(*GROUPS)})
    if architecture.generated:
        groups.loose.append(Unknown("some resources are generated at deploy time"))
    for group in groups.by_id.values():
        name = group.get("LogGroupName")
        if not isinstance(name, Unknown):
            groups.by_name[to_text(name) or ""].append(group)
        elif name.pieces == (PREFIX, "") and name.links[0] in functions.all:
            groups.by_function[name.links[0] or ""].append(group)
        elif _may_be_for_lambda(name):
            groups.loose.append(all_of([group.exists, _expires(group), name]))
    groups.has_lambda_names = any(text.startswith(PREFIX) for text in groups.by_name)
    return groups


def _may_be_for_lambda(name: Unknown) -> bool:
    start = name.pieces[0] if name.pieces else ""
    return start.startswith(PREFIX) or PREFIX.startswith(start)


def _own_groups(function: Resource, groups: LogGroups) -> list[Resource] | Unknown:
    """The groups with the name that Lambda uses when nothing else is chosen."""
    linked = groups.by_function[function.logical_id]
    name = function.get("FunctionName")
    if isinstance(name, Unknown):
        return name if groups.has_lambda_names and not linked else linked
    return [*linked, *groups.by_name.get(f"{PREFIX}{to_text(name)}", [])]


def _chosen(value: object, groups: LogGroups) -> list[Resource] | Unknown:
    if isinstance(value, Unknown):
        return value
    group = groups.by_id.get(target_of(value) or "")
    found = [group] if group else groups.by_name.get(to_text(value) or "", [])
    return found or Unknown("its log group is not in the template")


def _expires(group: Resource) -> Answer:
    days = group.get("RetentionInDays")
    return days if isinstance(days, Unknown) else days is not ABSENT


RULE = Rule(
    id="COST-002",
    title="Lambda logs kept forever",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.LOW,
    why="Lambda writes logs on every call, and CloudWatch keeps them forever unless you set a "
    "limit. You pay for all that storage every month, for logs nobody reads any more.",
    fix="Add a log group with the function's name and a retention time. If the function has "
    "already run, that group exists and creating it fails: import it into the stack, or set its "
    "retention outside the template. Logs older than the limit are deleted.",
    example="""
WorkerLogs:
  Type: AWS::Logs::LogGroup
  Properties:
    LogGroupName: !Sub /aws/lambda/${Worker}
    RetentionInDays: 30
""",
    docs="https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/"
    "Working-with-log-groups-and-streams.html",
    check=check,
)
