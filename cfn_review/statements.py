"""The statements of a resource policy. Shared by the rules about who may use a resource."""

from collections.abc import Callable
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Map,
    Resource,
    Seq,
    Unknown,
    any_of,
    to_text,
)

Path = tuple[str | int, ...]
STATEMENTS: Path = ("PolicyDocument", "Statement")
QUEUE_POLICIES = ("AWS::SQS::QueuePolicy", "AWS::SQS::QueueInlinePolicy")
AS_TEXT = Unknown("the policy is written as one text, which the tool doesn't read")
"""AWS accepts a policy as JSON in a text, too."""
TOPIC_POLICIES = ("AWS::SNS::TopicPolicy", "AWS::SNS::TopicInlinePolicy")


def statements_of(policy: Resource, start: Path = ()) -> list[tuple[Path, Any]]:
    """Each statement with its place. A single one may be written without a list. `start` is where
    the policy begins, when it is part of another resource."""
    place = (*start, *STATEMENTS)
    if is_text(policy.get(*place[:-1])):
        return [(place[:-1], AS_TEXT)]
    statements = policy.get(*place)
    if isinstance(statements, Seq):
        return [((*place, index), item) for index, item in enumerate(statements)]
    return [] if statements is ABSENT else [(place, statements)]


def is_text(document: Any) -> bool:
    return to_text(document) is not None


def part(statement: Any, name: str) -> Any:
    if isinstance(statement, Unknown):
        return statement
    return statement.get(name, ABSENT) if isinstance(statement, Map) else ABSENT


def has_effect(statement: Any, wanted: str) -> Answer:
    effect = part(statement, "Effect")
    return effect if isinstance(effect, Unknown) else to_text(effect) == wanted


def limits(statement: Any, matches: Callable[[str], bool]) -> Answer:
    """Whether a condition on such a key keeps others out. Keys are compared in lower case.

    An Allow does that when it names who may come in, as with `StringEquals`. With `StringNotEquals`
    it lets in all but one. For a Deny it's the other way round.
    """
    effect = part(statement, "Effect")
    if isinstance(effect, Unknown):
        return effect
    useless = names_the_others if to_text(effect) == "Allow" else names_who
    condition = part(statement, "Condition")
    if isinstance(condition, Unknown):
        return condition
    if not isinstance(condition, Map):
        return False
    return any_of(
        tests
        if isinstance(tests, Unknown)
        else isinstance(tests, Map) and any(matches(key.lower()) for key in tests)
        for operator, tests in condition.items()
        if not useless(operator)
    )


def names_the_others(operator: str) -> bool:
    """`StringNotEquals`, `ArnNotLike`, `NotIpAddress` and so on, which name the exceptions."""
    return "not" in operator.lower()


def names_who(operator: str) -> bool:
    """`Bool` and `Null` are neither: what they mean depends on their value."""
    kind = operator.lower().rpartition(":")[2].startswith(("string", "arn", "ipaddress"))
    return kind and not names_the_others(operator)
