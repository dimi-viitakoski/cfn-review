"""Put a template under the name of its stack, so that several can be reviewed as one.

`Vpc` becomes `network/Vpc` wherever the template names it, and every line remembers its file. The
rest of the program then needs no idea of stacks. Expects a template that `sam.py` has expanded.
"""

from collections.abc import Callable, Iterable
from dataclasses import replace
from typing import Any

from cfn_review.model import Line, Map, Seq
from cfn_review.template import PLACEHOLDER, Parameter, RawResource, Template


def put_in_stack(template: Template, stack: str, file: str) -> Template:
    return _Namer(template, stack, file).run()


class _Namer:
    def __init__(self, template: Template, stack: str, file: str) -> None:
        self.template = template
        self.stack = stack
        self.file = file
        self.names = {*template.parameters, *template.resources}
        self.copies: dict[int, Any] = {}
        """Globals share values between resources. A copy keeps that, or it could grow a lot."""

    def run(self) -> Template:
        template = self.template
        return replace(
            template,
            parameters={self.full(p.name): self.parameter(p) for p in template.parameters.values()},
            mappings=self.copy(template.mappings),
            conditions=self.section(template.conditions, self.test),
            resources={
                self.full(raw.logical_id): self.resource(raw) for raw in template.resources.values()
            },
            outputs=self.section(template.outputs, self.output),
            generated={self.full(n): self.line(at) for n, at in template.generated.items()},
        )

    def full(self, name: str) -> str:
        return f"{self.stack}/{name}"

    def known(self, name: str, names: Iterable[str] | None = None) -> str:
        """The full name of something in this template. Anything else stays as written."""
        return self.full(name) if name in (self.names if names is None else names) else name

    def line(self, line: int) -> Line:
        return Line(line, self.file)

    def parameter(self, parameter: Parameter) -> Parameter:
        return replace(
            parameter,
            name=self.full(parameter.name),
            body=self.copy(parameter.body),
            line=self.line(parameter.line),
        )

    def resource(self, raw: RawResource) -> RawResource:
        return replace(
            raw,
            logical_id=self.full(raw.logical_id),
            condition=raw.condition and self.known(raw.condition, self.template.conditions),
            properties=self.copy(raw.properties),
            line=self.line(raw.line),
            update_policy=self.copy(raw.update_policy),
            waits_for=frozenset(map(self.known, raw.waits_for)),
        )

    def section(self, section: Map, change: Any) -> Map:
        result = Map(self.line(section.line))
        for name, body in section.items():
            result.put(self.full(name), change(body), self.line(section.lines[name]))
        return result

    def output(self, body: Any) -> Any:
        copy = self.copy(body)
        if isinstance(copy, Map) and isinstance(copy.get("Condition"), str):
            copy["Condition"] = self.known(copy["Condition"], self.template.conditions)
        return copy

    def test(self, raw: Any) -> Any:
        """A condition: only here does `Condition: Name` mean another one."""
        if isinstance(raw, Map) and isinstance(raw.get("Condition"), str):
            return self.output(raw)
        if not isinstance(raw, Map) or len(raw) != 1:
            return self.copy(raw)
        [(name, argument)] = raw.items()
        if name not in ("Fn::And", "Fn::Or", "Fn::Not") or not isinstance(argument, Seq):
            return self.copy(raw)
        tests = Seq(self.line(argument.line))
        for item, line in zip(argument, argument.lines, strict=True):
            tests.add(self.test(item), self.line(line))
        result = Map(self.line(raw.line))
        result.put(name, tests, self.line(raw.lines[name]))
        return result

    # --- values ---------------------------------------------------------------------------

    def copy(self, value: Any) -> Any:
        if not isinstance(value, (Map, Seq)):
            return value
        if id(value) not in self.copies:
            self.copies[id(value)] = (
                self.copy_map(value) if isinstance(value, Map) else self.copy_list(value)
            )
        return self.copies[id(value)]

    def copy_list(self, items: Seq) -> Seq:
        result = Seq(self.line(items.line))
        for item, line in zip(items, items.lines, strict=True):
            result.add(self.copy(item), self.line(line))
        return result

    def copy_map(self, raw: Map) -> Map:
        result = Map(self.line(raw.line))
        for key, value in raw.items():
            result.put(key, self.copy(value), self.line(raw.lines[key]))
        rename: dict[str, Callable[[str], str]] = {
            "Ref": self.known,
            "Fn::GetAtt": self.attribute,
            "Fn::Sub": self.text,
            "Fn::If": lambda name: self.known(name, self.template.conditions),
        }
        for key in rename.keys() & raw.keys():
            argument = raw[key]
            if isinstance(argument, str):
                result[key] = rename[key](argument)
            elif isinstance(argument, Seq) and argument and isinstance(argument[0], str):
                own = argument[1] if len(argument) > 1 and isinstance(argument[1], Map) else ()
                first = self.text(argument[0], own) if key == "Fn::Sub" else argument[0]
                # The argument may be shared with another place: change only the copy made here.
                result[key] = self.copy_list(argument)
                result[key][0] = first if key == "Fn::Sub" else rename[key](first)
        return result

    def attribute(self, text: str) -> str:
        name, dot, rest = text.partition(".")
        return self.known(name) + dot + rest

    def text(self, text: str, own: Any = ()) -> str:
        """The text of an Fn::Sub, where `own` are the names that it brings itself."""
        return PLACEHOLDER.sub(
            lambda match: (
                match[0] if match[1].strip() in own else f"${{{self.attribute(match[1].strip())}}}"
            ),
            text,
        )
