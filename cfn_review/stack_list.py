"""Which stacks to review together: from the command line, or from a small file kept with them.

stacks:
  network:                        # the name of the stack in AWS
    template: network.yaml        # relative to this file
    parameters: {Env: prod}
  app:
    template: app.yaml
    connect:                      # parameters that get a value from another stack
      VpcId: network.VpcId        # an output, or a resource such as network.Database
      SubnetIds: [network.SubnetA, network.SubnetB]
nested:                           # templates that others contain, if any
  - database.yaml
"""

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from cfn_review.join import GivenStack
from cfn_review.model import Map, Seq, to_text
from cfn_review.scenarios import ScenarioError
from cfn_review.template import Template, TemplateError, load, read_file, read_yaml

STACK_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,127}")
SOURCE = re.compile(r"[A-Za-z][A-Za-z0-9-]*\.[A-Za-z0-9.]+")
STACK_KEYS = {"template", "parameters", "connect"}


def from_arguments(
    arguments: Sequence[str], known: Mapping[str, Template] | None = None
) -> list[GivenStack]:
    """`name=file`, or only `file` when the name of the stack isn't known.

    `known` has the templates that were read before.
    """
    named = [_split(argument) for argument in arguments]
    labels = _labels(named)
    return [
        GivenStack(label, known[file], file, name)
        if known and file in known
        else _given(label, Path(file), Path(file), name)
        for label, (name, file) in zip(labels, named, strict=True)
    ]


def is_named(argument: str) -> bool:
    return bool(_split(argument)[0])


def _split(argument: str) -> tuple[str | None, str]:
    name, equals, file = argument.partition("=")
    if not equals or Path(argument).exists():
        return None, argument
    if not STACK_NAME.fullmatch(name):
        raise ScenarioError(
            f"{argument!r}: the name of a stack has only letters, digits and -, "
            "and starts with a letter"
        )
    return name, file


def _labels(named: Sequence[tuple[str | None, str]]) -> list[str]:
    """What the report calls each stack: its name, or else that of its file."""
    names = [name for name, _ in named if name]
    if len(set(names)) < len(names):
        raise ScenarioError("two stacks have the same name")
    taken = set(names)
    labels = []
    for name, file in named:
        label = name or _free(re.sub(r"[^A-Za-z0-9-]", "-", Path(file).stem), taken)
        taken.add(label)
        labels.append(label)
    return labels


def _free(wanted: str, taken: set[str]) -> str:
    number, label = 2, wanted
    while label in taken:
        label, number = f"{wanted}-{number}", number + 1
    return label


def _given(label: str, file: Path, shown: Path, name: str | None) -> GivenStack:
    try:
        return GivenStack(label, load(file), shown.as_posix(), name)
    except TemplateError as error:
        raise ScenarioError(f"{shown.as_posix()}: {error}") from None


def with_values(given: Sequence[GivenStack], values: Mapping[str, str]) -> list[GivenStack]:
    """`--param` values, for every stack that has a parameter with that name."""
    for name in values:
        if not any(name in stack.template.parameters for stack in given):
            raise ScenarioError(f"no template has a parameter {name!r}")
    result = []
    for stack in given:
        own = {n: v for n, v in values.items() if n in stack.template.parameters}
        connections = {n: s for n, s in stack.connections.items() if n not in own}
        result.append(replace(stack, values={**stack.values, **own}, connections=connections))
    return result


# --- the file -----------------------------------------------------------------------------


def from_file(path: Path) -> list[GivenStack]:
    root = read_yaml(read_file(path))
    if not isinstance(root, Map) or not set(root) <= {"stacks", "nested"}:
        raise TemplateError("expected 'stacks', and 'nested' if needed")
    stacks = root.get("stacks")
    if not isinstance(stacks, Map) or not stacks:
        raise TemplateError("'stacks' must have a name for each stack", root.line)
    given = [_stack(path.parent, name, stacks[name], stacks.lines[name]) for name in stacks]
    nested = root.get("nested")
    if nested is None:
        return given
    if not isinstance(nested, Seq) or not all(isinstance(item, str) for item in nested):
        raise TemplateError("'nested' must be a list of files", root.lines["nested"])
    labels = _labels([(stack.label, "") for stack in given] + [(None, file) for file in nested])
    for label, file in zip(labels[len(given) :], nested, strict=True):
        given.append(_given(label, *_place(path.parent, file), None))
    return given


def _stack(folder: Path, name: str, body: Any, line: int) -> GivenStack:
    if not STACK_NAME.fullmatch(name):
        raise TemplateError(f"{name!r} can't be the name of a stack", line)
    if not isinstance(body, Map) or not isinstance(body.get("template"), str):
        raise TemplateError(f"stack {name!r} needs a 'template'", line)
    for key in body:
        if key not in STACK_KEYS:
            raise TemplateError(f"unknown key {key!r} in a stack", body.lines[key])
    given = _given(name, *_place(folder, body["template"]), name)
    values = {key: _value(key, item, at) for key, item, at in _entries(body, "parameters")}
    connections = {key: _sources(key, item, at) for key, item, at in _entries(body, "connect")}
    if both := sorted(values.keys() & connections.keys()):
        raise TemplateError(f"{both[0]!r} is in 'parameters' and in 'connect'", line)
    return replace(given, values=values, connections=connections)


def _place(folder: Path, file: str) -> tuple[Path, Path]:
    """Where a template is, and the shortest way to say so."""
    path = folder / file
    return path, Path(os.path.normpath(path))


def _entries(body: Map, key: str) -> list[tuple[str, Any, int]]:
    entries = body.get(key)
    if entries is None:
        return []
    if not isinstance(entries, Map):
        raise TemplateError(f"{key!r} must be a set of named values", body.lines[key])
    return [(name, value, entries.lines[name]) for name, value in entries.items()]


def _value(name: str, value: Any, line: int) -> str:
    items = value if isinstance(value, Seq) else [value]
    texts = [to_text(item) for item in items]
    if None in texts:
        raise TemplateError(f"the value of {name!r} must be a text, a number or a list", line)
    return ",".join(text for text in texts if text is not None)


def _sources(name: str, value: Any, line: int) -> tuple[str, ...]:
    items = value if isinstance(value, Seq) else [value]
    if not items or not all(isinstance(i, str) and SOURCE.fullmatch(i) for i in items):
        raise TemplateError(f"{name!r} needs the form stack.Output, or a list of those", line)
    return tuple(items)
