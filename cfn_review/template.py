"""Load a YAML or JSON template into plain data with line numbers.

Templates are untrusted: only plain data is ever built. Short-form tags become their long
form, so `!Ref X` and `{"Ref": "X"}` look the same to the rest of the program.
"""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from yaml.composer import Composer
from yaml.parser import Parser
from yaml.reader import Reader
from yaml.resolver import Resolver
from yaml.scanner import Scanner

from cfn_review.model import ABSENT, Map, Seq, to_text

MAX_BYTES = 1024 * 1024  # CloudFormation's own limit for a template in S3
MAX_DEPTH = 100

YAML_TAG = "tag:yaml.org,2002:"
COLLECTION_TAGS = {YAML_TAG + "map", YAML_TAG + "seq"}
PLACEHOLDER = re.compile(r"\$\{([^${}]*)\}")
"""A name inside the text of an Fn::Sub."""
PLAIN_NAMES = {"Ref", "Condition"}
FUNCTION_NAMES = {
    "And", "Base64", "Cidr", "Contains", "EachMemberEquals", "EachMemberIn", "Equals",
    "FindInMap", "GetAtt", "GetAZs", "GetStackOutput", "If",
    "ImportValue", "Join", "Length", "Not", "Or",
    "RefAll", "Select", "Split", "Sub", "ToJsonString", "Transform", "ValueOf", "ValueOfAll",
}  # fmt: skip


class TemplateError(Exception):
    """The template can't be read. The message is meant for the user."""

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(f"line {line}: {message}" if line else message)
        self.line = line


@dataclass(frozen=True)
class Parameter:
    name: str
    type: str
    default: str | None
    allowed_values: tuple[str, ...]
    no_echo: bool
    body: Map
    """As written, with the lines of its settings."""
    line: int


@dataclass(frozen=True)
class RawResource:
    """A resource as written, with its functions not yet resolved."""

    logical_id: str
    type: str
    condition: str | None
    properties: Map
    line: int
    update_policy: Any = ABSENT
    waits_for: frozenset[str] = frozenset()
    """The names it mentions anywhere or lists in DependsOn. CloudFormation creates those first."""
    ignore_globals: Any = ABSENT
    """SAM only: the names of the Globals it doesn't want, or `*` for all."""
    deletion_policy: str | None = None


@dataclass(frozen=True)
class Template:
    parameters: dict[str, Parameter]
    mappings: Map
    conditions: Map
    resources: dict[str, RawResource]
    outputs: Map
    globals: Map
    """Settings that SAM adds to every resource of a type."""
    generated: dict[str, int]
    """Entries under Resources that a transform or loop expands at deploy time, with lines."""
    rewritten: bool = False
    """Whether a macro, or a loop in the outputs, may still change it before AWS reads it."""


def load(path: Path) -> Template:
    return parse(read_file(path))


def read_file(path: Path) -> str:
    try:
        with path.open("rb") as file:
            data = file.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raise TemplateError("file not found") from None
    except OSError as error:
        raise TemplateError(f"can't read the file: {error.strerror}") from None
    if len(data) > MAX_BYTES:
        raise TemplateError("larger than 1 MB, the most CloudFormation accepts")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise TemplateError("not a UTF-8 text file") from None


def parse(text: str) -> Template:
    root = read_yaml(text)
    if not isinstance(root, Map):
        raise TemplateError("not a CloudFormation template: expected named sections at the top")
    if not _section(root, "Resources"):
        raise TemplateError("no resources: a template needs a Resources section")
    resources = _section(root, "Resources")
    generated = {name: resources.lines[name] for name in resources if name.startswith("Fn::")}
    return Template(
        parameters={
            name: _parameter(name, body, line) for name, body, line in _entries(root, "Parameters")
        },
        mappings=_section(root, "Mappings"),
        conditions=_section(root, "Conditions"),
        resources={
            name: _resource(name, body, line)
            for name, body, line in _entries(root, "Resources")
            if name not in generated
        },
        outputs=_section(root, "Outputs"),
        globals=_section(root, "Globals"),
        generated=generated,
        rewritten=_has_macro(root.get("Transform"))
        or any(name.startswith("Fn::") for name in _section(root, "Outputs")),
    )


def _has_macro(transform: Any) -> bool:
    """The transforms of AWS leave what is written as it is. `AWS::Include` may add to it."""
    items = transform if isinstance(transform, Seq) else (transform,)
    names = [item.get("Name") if isinstance(item, Map) else item for item in items if item]
    return any(n == "AWS::Include" or not str(n).startswith("AWS::") for n in names)


# --- sections -----------------------------------------------------------------------------


def _section(owner: Map, name: str) -> Map:
    """A named block. Missing and empty are the same thing here."""
    value = owner.get(name)
    if value is None:
        return Map(owner.lines.get(name, owner.line))
    if not isinstance(value, Map):
        raise TemplateError(f"{name} must be a set of named values", owner.lines[name])
    return value


def _entries(root: Map, name: str) -> list[tuple[str, Any, int]]:
    section = _section(root, name)
    return [(key, value, section.lines[key]) for key, value in section.items()]


def _parameter(name: str, body: Any, line: int) -> Parameter:
    if not isinstance(body, Map) or not isinstance(body.get("Type"), str):
        raise TemplateError(f"parameter {name!r} has no Type", line)
    default = body.get("Default")
    if default is not None and to_text(default) is None:
        raise TemplateError(f"the Default of parameter {name!r} must be a single value", line)
    allowed = body.get("AllowedValues")
    return Parameter(
        name=name,
        type=body["Type"],
        default=to_text(default),
        allowed_values=tuple(str(to_text(v)) for v in allowed) if isinstance(allowed, Seq) else (),
        no_echo=(to_text(body.get("NoEcho")) or "").lower() == "true",
        body=body,
        line=line,
    )


def _resource(name: str, body: Any, line: int) -> RawResource:
    if not isinstance(body, Map) or not isinstance(body.get("Type"), str):
        raise TemplateError(f"resource {name!r} has no Type", line)
    condition = body.get("Condition")
    if condition is not None and not isinstance(condition, str):
        raise TemplateError(f"the Condition of resource {name!r} must be a name", line)
    policy = body.get("UpdatePolicy", ABSENT)
    properties = _section(body, "Properties")
    names = frozenset(_names_in(body))
    ignored = body.get("IgnoreGlobals", ABSENT)
    kept = to_text(body.get("DeletionPolicy"))
    return RawResource(
        name, body["Type"], condition, properties, line, policy, names, ignored, kept
    )


def _names_in(body: Map) -> Iterator[str]:
    depends_on = body.get("DependsOn")
    for name in depends_on if isinstance(depends_on, Seq) else [depends_on]:
        if isinstance(name, str):
            yield name
    yield from references(body)


def references(value: Any) -> Iterator[str]:
    """The first part of every Ref, GetAtt and Sub, whether or not it means a resource."""
    if isinstance(value, Seq):
        for item in value:
            yield from references(item)
    elif isinstance(value, Map):
        for key, item in value.items():
            text = item[0] if isinstance(item, Seq) and item else item
            if key in ("Ref", "Fn::GetAtt") and isinstance(text, str):
                yield text.split(".")[0]
            elif key == "Fn::Sub" and isinstance(text, str):
                yield from (name.strip().split(".")[0] for name in PLACEHOLDER.findall(text))
            yield from references(item)


# --- YAML and JSON ------------------------------------------------------------------------


class _Nodes(Composer, Resolver):
    """Builds nodes without the YAML 1.1 surprises: dates, 22:22 and 010 stay text."""

    yaml_implicit_resolvers: dict[str, Any] = {}  # noqa: RUF012 (PyYAML's own design)

    def compose_node(self, parent: Any, index: Any) -> Any:
        events: Any = self  # the class that uses this one reads the events
        if events.check_event(yaml.AliasEvent):
            line = events.peek_event().start_mark.line + 1
            raise TemplateError("YAML aliases (*name) are not supported by CloudFormation", line)
        return super().compose_node(parent, index)


class _Careful(_Nodes, Reader, Scanner, Parser):
    """The reader in Python. It decides what is valid, and its messages are easier to read."""

    def __init__(self, text: str) -> None:
        Reader.__init__(self, text)
        Scanner.__init__(self)
        Parser.__init__(self)
        Composer.__init__(self)
        Resolver.__init__(self)


_Nodes.add_implicit_resolver(
    YAML_TAG + "bool",
    re.compile(r"^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$"),
    list("yYnNtTfFoO"),
)
_Nodes.add_implicit_resolver(
    YAML_TAG + "int", re.compile(r"^(?:0|-?[1-9][0-9]{0,17})$"), list("-0123456789")
)
_Nodes.add_implicit_resolver(
    YAML_TAG + "null", re.compile(r"^(?:~|null|Null|NULL|)$"), ["~", "n", "N", ""]
)
READERS: list[Any] = [_Careful]
"""The first one that can read the text is used."""
if yaml.__with_libyaml__:
    from yaml.cyaml import CParser  # type: ignore[attr-defined]

    class _Quick(_Nodes, CParser):
        """The reader in C, about five times faster. What it refuses, the other one tries again."""

        def __init__(self, text: str) -> None:
            CParser.__init__(self, text)
            Composer.__init__(self)
            Resolver.__init__(self)

    READERS.insert(0, _Quick)


def read_yaml(text: str) -> Any:
    """Plain data from untrusted YAML or JSON."""
    try:
        is_json = _is_json(text)
        # Valid JSON has tabs only as indentation, which YAML would refuse.
        node = _nodes(text.replace("\t", " ") if is_json else text)
        return None if node is None else _convert(node, 0)
    except yaml.MarkedYAMLError as error:
        line = error.problem_mark.line + 1 if error.problem_mark else None
        raise TemplateError(f"not valid YAML or JSON: {error.problem}", line) from None
    except yaml.YAMLError:
        raise TemplateError("not valid YAML or JSON: it contains unreadable characters") from None
    except RecursionError:
        raise TemplateError("nested too deeply") from None


def _nodes(text: str) -> yaml.Node | None:
    # The quick reader allows tabs where the careful one refuses them, and it drops a byte order
    # mark in the middle of a file.
    readers = READERS[-1:] if "\t" in text or "\ufeff" in text else READERS
    for reader in readers:
        try:
            loader = reader(text)
            try:
                node: yaml.Node | None = loader.get_single_node()
                return node
            finally:
                loader.dispose()
        except (yaml.YAMLError, UnicodeError):
            if reader is READERS[-1]:
                raise
    return None


def _is_json(text: str) -> bool:
    if not text.lstrip().startswith("{"):
        return False
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _convert(node: yaml.Node, depth: int) -> Any:
    line = node.start_mark.line + 1
    if depth > MAX_DEPTH:
        raise TemplateError("nested too deeply", line)
    if not node.tag.startswith("!") or node.tag == "!":
        return _convert_plain(node, depth)
    function = _function_name(node.tag, line)
    call = Map(line)
    # `!Ref 123` names something: a tagged scalar is always text.
    argument = node.value if isinstance(node, yaml.ScalarNode) else _convert_plain(node, depth)
    call.put(function, argument, line)
    return call


def _function_name(tag: str, line: int) -> str:
    name = tag[1:]
    if name in PLAIN_NAMES:
        return name
    if name in FUNCTION_NAMES:
        return f"Fn::{name}"
    raise TemplateError(f"unknown tag {tag!r}", line)


def _convert_plain(node: yaml.Node, depth: int) -> Any:
    line = node.start_mark.line + 1
    standard = node.tag in COLLECTION_TAGS or node.tag.startswith("!")
    if isinstance(node, yaml.CollectionNode) and not standard:
        raise TemplateError(f"unsupported value type {node.tag!r}", line)
    if isinstance(node, yaml.MappingNode):
        return _convert_map(node, depth)
    if isinstance(node, yaml.SequenceNode):
        items = Seq(line)
        for child in node.value:
            items.add(_convert(child, depth + 1), child.start_mark.line + 1)
        return items
    if isinstance(node, yaml.ScalarNode):
        return _convert_scalar(node, line)
    raise TemplateError("unsupported content", line)


def _convert_map(node: yaml.MappingNode, depth: int) -> Map:
    result = Map(node.start_mark.line + 1)
    for key_node, value_node in node.value:
        line = key_node.start_mark.line + 1
        if not isinstance(key_node, yaml.ScalarNode):
            raise TemplateError("a key must be plain text", line)
        key = key_node.value  # as written: 443 and 123456789012 are names here
        if key in result:
            raise TemplateError(f"{key!r} appears twice", line)
        result.put(key, _convert(value_node, depth + 1), line)
    return result


def _convert_scalar(node: yaml.ScalarNode, line: int) -> str | int | bool | None:
    kind = node.tag.removeprefix(YAML_TAG)
    if kind in ("str", "!"):
        return _join_surrogates(node.value)
    if kind == "null":
        return None
    try:
        if kind == "int":
            return int(node.value)
        if kind == "bool":
            return yaml.SafeLoader.bool_values[node.value.lower()]
    except (ValueError, KeyError):
        pass
    raise TemplateError(f"unsupported value type {node.tag!r}", line)


def _join_surrogates(text: str) -> str:
    """JSON writes an emoji as two escapes, which the YAML parser leaves as two halves."""
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
