"""REL-026: a function that starts itself again with what it writes.

High when the code in the template really writes there. Medium when only the role or a variable
says so. Silent when a filter, such as a prefix, may keep the function's own work out.

A queue or topic needs more proof, because some functions use their own on purpose: to look again
later, or to split up their work. There the code has to be in the template, and a queue counts only
when that code has no condition that could stop it.
"""

import re
from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.lambdas import Functions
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
    all_of,
    target_of,
    to_text,
)
from cfn_review.permissions import Need, asks_for, may, role_of, statements_by_target

VARIABLES = ("Environment", "Variables")


class Kind(NamedTuple):
    actions: tuple[str, ...]
    calls: re.Pattern[str]
    """How code in Python or JavaScript writes there."""


KINDS = {
    "AWS::S3::Bucket": Kind(
        ("s3:PutObject",),
        re.compile(r"\b(put_object|upload_file(obj)?|copy_object|putObject|PutObjectCommand)\b"),
    ),
    "AWS::DynamoDB::Table": Kind(
        ("dynamodb:PutItem", "dynamodb:UpdateItem"),
        re.compile(
            r"\b(put_item|update_item|batch_writer|putItem|updateItem|(Put|Update)(Item)?Command)\b"
        ),
    ),
    "AWS::SQS::Queue": Kind(
        ("sqs:SendMessage",),
        re.compile(r"\b(send_message(_batch)?|sendMessage|SendMessage(Batch)?Command)\b"),
    ),
    "AWS::SNS::Topic": Kind(
        ("sns:Publish",), re.compile(r"\b(sns\.publish|\.publish|PublishCommand)\b")
    ),
}
CHECKS = re.compile(r"\b(startswith|endswith|startsWith|endsWith|includes|match)\(")
"""The code may skip its own files."""
CONDITION = re.compile(r"\bif\b")
ON_PURPOSE = ("AWS::SQS::Queue", "AWS::SNS::Topic")


class Step(NamedTuple):
    """One thing hands its events to another."""

    start: str
    end: str
    holder: Resource
    path: tuple[str | int, ...]
    evidence: Evidence
    is_code: bool = True


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    functions = Functions(architecture)
    steps = [*_deliveries(architecture, functions), *_writes(architecture, functions)]
    reported: set[str] = set()
    for name, function in functions.all.items():
        if name in reported or to_text(function.get("RecursiveLoop")) == "Allow":
            continue
        loop = _way_back(steps, name)
        if not loop:
            continue
        reported |= {step.start for step in loop}
        names = {place for step in loop for place in (step.start, step.holder.logical_id)}
        answer = all_of(architecture.resources[place].exists for place in sorted(names))
        if isinstance(answer, Unknown):
            yield CouldNotCheck(function, (), answer)
        elif answer:
            severity = None if all(step.is_code for step in loop) else Severity.MEDIUM
            yield Problem(function, (), tuple(step.evidence for step in loop), severity)


def _way_back(steps: list[Step], start: str) -> list[Step]:
    """The shortest way from a function to itself, or nothing."""
    ways = [[step] for step in steps if step.start == start]
    seen = {start}
    while ways:
        way = ways.pop(0)
        end = way[-1].end
        if end == start:
            return way
        if end not in seen:
            seen.add(end)
            ways += [[*way, step] for step in steps if step.start == end]
    return []


# --- who hands events to whom -------------------------------------------------------------


def _deliveries(architecture: Architecture, functions: Functions) -> Iterator[Step]:
    for mapping in architecture.of_type("AWS::Lambda::EventSourceMapping"):
        source = target_of(mapping.get("EventSourceArn"))
        name = functions.find(mapping.get("FunctionName"))
        if source and isinstance(name, str) and mapping.get("FilterCriteria") is ABSENT:
            yield _step(source, name, mapping, ("EventSourceArn",))
    for topic in architecture.of_type("AWS::SNS::Topic"):
        items = topic.get("Subscription")
        for number, item in enumerate(items if isinstance(items, Seq) else ()):
            if isinstance(item, Map) and (end := _end(functions, item.get("Endpoint"))):
                yield _step(topic.logical_id, end, topic, ("Subscription", number, "Endpoint"))
    for subscription in architecture.of_type("AWS::SNS::Subscription"):
        source = target_of(subscription.get("TopicArn"))
        end = _end(functions, subscription.get("Endpoint"))
        if source and end and subscription.get("FilterPolicy") is ABSENT:
            yield _step(source, end, subscription, ("Endpoint",))
    for bucket in architecture.of_type("AWS::S3::Bucket"):
        for kind in ("Lambda", "Queue", "Topic"):
            yield from _notices(functions, bucket, kind)


def _notices(functions: Functions, bucket: Resource, kind: str) -> Iterator[Step]:
    start = ("NotificationConfiguration", f"{kind}Configurations")
    items = bucket.get(*start)
    for number, item in enumerate(items if isinstance(items, Seq) else ()):
        if not isinstance(item, Map) or "Filter" in item:
            continue
        event = to_text(item.get("Event")) or ""
        if not event.startswith("s3:ObjectCreated:"):
            continue
        key = "Function" if kind == "Lambda" else kind
        if end := _end(functions, item.get(key)):
            yield _step(bucket.logical_id, end, bucket, (*start, number, key))


def _end(functions: Functions, value: Any) -> str | None:
    name = functions.find(value)
    return name if isinstance(name, str) else target_of(value)


def _step(start: str, end: str, holder: Resource, path: tuple[str | int, ...]) -> Step:
    text = f"{start} hands what arrives to {end}"
    return Step(start, end, holder, path, Evidence(text, holder.line_of(*path)))


# --- what a function writes ---------------------------------------------------------------


def _writes(architecture: Architecture, functions: Functions) -> Iterator[Step]:
    for name, function in functions.all.items():
        role = role_of(architecture, function.get("Role"))
        variables = function.get(*VARIABLES)
        named = {
            target_of(value): key
            for key, value in (variables.items() if isinstance(variables, Map) else ())
        }
        code = to_text(function.get("Code", "ZipFile"))
        by_role = statements_by_target(architecture, role) if role else {}
        for kind, how in KINDS.items():
            targets = list(architecture.of_type(kind))
            asked = {
                t.logical_id: _asked(architecture, role, t, how)
                for t in targets
                if t.logical_id in by_role
            }
            known = [t for t in targets if t.logical_id in named or asked.get(t.logical_id)]
            if code is not None:
                call = how.calls.search(code)
                can_stop = CONDITION.search(code) is not None
                if call is None or (kind == "AWS::SQS::Queue" and can_stop):
                    continue
                checks = can_stop if kind in ON_PURPOSE else CHECKS.search(code) is not None
                for target in known or (targets if len(targets) == 1 else []):
                    if _may_write(architecture, role, target, how):
                        text = f"the code of {name} writes to {target.logical_id}"
                        line = function.line_of("Code", "ZipFile")
                        yield Step(
                            name, target.logical_id, function, (), Evidence(text, line), not checks
                        )
                continue
            for target in known if kind not in ON_PURPOSE else ():
                evidence = asked.get(target.logical_id)
                if evidence is not None:
                    yield Step(name, target.logical_id, function, (), evidence, False)


def _may_write(
    architecture: Architecture, role: Resource | None, target: Resource, how: Kind
) -> bool:
    if role is None:
        return True  # it comes from outside, and the code says enough
    needs = [Need(action, target, objects=action.startswith("s3:")) for action in how.actions]
    return any(may(architecture, role, need) is not False for need in needs)


def _asked(
    architecture: Architecture, role: Resource | None, target: Resource, how: Kind
) -> Evidence | None:
    if role is None:
        return None
    for action in how.actions:
        need = Need(action, target, objects=action.startswith("s3:"))
        for resource, path in asks_for(architecture, role, need):
            text = f"{role.logical_id} is for writing to {target.logical_id}"
            return Evidence(text, resource.line_of(*path))
    return None


RULE = Rule(
    id="REL-026",
    title="Function that triggers itself",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Everything the function writes starts it once more, so one event never ends. You pay "
    "for every round, and other functions in the account may find no room to run. Lambda stops "
    "some of these loops after about 16 rounds, but not those through DynamoDB.",
    fix="Let the function write somewhere else, such as a second bucket, table or queue. "
    "If it has to be the same place, use a filter to keep out what the function wrote"
    " itself, for example a prefix for new files. To stop a loop that is already "
    "running, set the function's reserved concurrency to 0.",
    example="""
NotificationConfiguration:
  LambdaConfigurations:
    - Event: s3:ObjectCreated:*
      Function: !GetAtt Resize.Arn
      Filter:
        S3Key:
          Rules:
            - Name: prefix
              Value: uploads/
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/invocation-recursion.html",
    check=check,
)
