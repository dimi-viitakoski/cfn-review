"""Which resources mention another one. Shared by the rules that ask what uses something."""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    Architecture,
    AttributeRef,
    Map,
    Resource,
    Seq,
    Unknown,
    target_of,
    to_text,
)

PASSING_ON = ("AWS::SSM::Parameter", "AWS::CloudFormation::Stack")
"""Types that only hand a name to something outside the template, like an output does."""


def users_of(architecture: Architecture, logical_id: str) -> list[Resource]:
    """The resources whose properties mention this one, without those that only pass it on.

    Also one that does so only when a condition is true that isn't known here.
    """
    users = architecture.once("users", lambda: _users(architecture))
    return [user for user in users.get(logical_id, []) if user.logical_id != logical_id]


def _users(architecture: Architecture) -> dict[str, list[Resource]]:
    """For each name, who mentions it. Many rules ask, so all resources are read only once."""
    found: dict[str, list[Resource]] = {}
    for resource in architecture.resources.values():
        if resource.type not in PASSING_ON:
            for name in dict.fromkeys(may_mention(resource.properties)):
                found.setdefault(name, []).append(resource)
    return found


def name_is_passed_on(architecture: Architecture, logical_id: str) -> bool:
    """Whether something outside the template may get its name, and not only its ARN.

    Adding a policy to a role takes the name.
    """
    if logical_id in architecture.handed_out and any(
        logical_id in written_names(_without_arns(item.properties))
        for item in architecture.written
        if item.type == "Output"
    ):
        return True
    return any(
        _gives_name(resource.properties, logical_id)
        for resource in architecture.of_type(*PASSING_ON)
        if resource.logical_id not in architecture.joined
    )


def _without_arns(value: Any) -> Any:
    """An unresolved value without `!GetAtt Name.Arn` and `${Name.Arn}`."""
    if isinstance(value, Map):
        got = value.get("Fn::GetAtt")
        parts = [to_text(p) or "" for p in got] if isinstance(got, Seq) else [to_text(got) or ""]
        if ".".join(parts).endswith(".Arn"):
            return ""
        copy = Map(value.line)
        for key, item in value.items():
            copy.put(key, _without_arns(item), value.lines[key])
        return copy
    if isinstance(value, Seq):
        items = Seq(value.line)
        for item, line in zip(value, value.lines, strict=True):
            items.add(_without_arns(item), line)
        return items
    return re.sub(r"\$\{[^{}.]*\.Arn\}", "", value) if isinstance(value, str) else value


def _gives_name(value: Any, logical_id: str) -> bool:
    if isinstance(value, (Map, Seq)):
        items = value.values() if isinstance(value, Map) else value
        return any(_gives_name(item, logical_id) for item in items)
    if isinstance(value, Unknown) and value.choices:
        return any(_gives_name(choice, logical_id) for choice in value.choices)
    if isinstance(value, AttributeRef) and value.attribute == "Arn":
        return False
    return logical_id in mentions(value)


def is_passed_on(architecture: Architecture, logical_id: str) -> bool:
    """Whether something outside the template may use it."""
    return logical_id in architecture.handed_out or logical_id in architecture.once(
        "passed on", lambda: _passed_on(architecture)
    )


def _passed_on(architecture: Architecture) -> set[str]:
    return {
        name
        for resource in architecture.of_type(*PASSING_ON)
        if resource.logical_id not in architecture.joined
        for name in may_mention(resource.properties)
    }


def mentions(value: Any) -> Iterator[str]:
    if isinstance(value, Unknown):
        yield from (link for link in value.links if link)
    elif isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from mentions(item)
    elif target := target_of(value):
        yield target


def may_mention(value: Any) -> Iterator[str]:
    """Like `mentions`, but also what stands in an `Fn::If` whose condition is not known."""
    yield from mentions(value)
    for choice in _choices(value):
        yield from may_mention(choice)


def _choices(value: Any) -> Iterator[Any]:
    if isinstance(value, Unknown):
        yield from value.choices
    elif isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from _choices(item)


def written_names(value: Any) -> Iterator[str]:
    """Every text in an unresolved value, and its first part: `Name` for `Name.Attribute`."""
    if isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from written_names(item)
    elif text := to_text(value):
        for part in text.replace("${", "}").split("}"):
            yield part.split(".")[0]


def created_before(architecture: Architecture, logical_id: str) -> set[str]:
    """Everything CloudFormation creates before this resource, also through other resources."""
    found: set[str] = set()
    todo = [logical_id]
    while todo:
        resource = architecture.resources.get(todo.pop())
        new = (resource.waits_for if resource else frozenset()) - found
        found |= new
        todo += new
    return found


def is_named(architecture: Architecture, resource: Resource, *path: str) -> bool:
    """Whether another resource writes this one's name as text instead of linking to it.

    A name that is only partly known, such as `${Stage}-load`, counts when its known parts appear.
    """
    name = resource.get(*path)
    parts = name.pieces if isinstance(name, Unknown) else (to_text(name) or "",)
    parts = tuple(part for part in parts if part)
    if not parts:
        return False
    return any(
        all(part in text for part in parts)
        for owner, texts in architecture.once("texts", lambda: _texts(architecture))
        if owner != resource.logical_id
        for text in texts
    )


def _texts(architecture: Architecture) -> list[tuple[str, tuple[str, ...]]]:
    """Every text in each resource."""
    return [
        (resource.logical_id, tuple(dict.fromkeys(texts_in(resource.properties))))
        for resource in architecture.resources.values()
    ]


def texts_in(value: Any) -> Iterator[str]:
    if isinstance(value, Unknown):
        yield "".join(piece for piece in value.pieces if piece)
        for choice in value.choices:
            yield from texts_in(choice)
    elif isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from texts_in(item)
    elif text := to_text(value):
        yield text
