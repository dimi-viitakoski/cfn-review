"""Join several stacks into one architecture, as `docs/how-it-works.md` describes.

Each template is resolved by its own `Resolver`, which asks here for whatever comes from another
stack. A value is only worked out when somebody asks for it, so the order of the files doesn't
matter. Nothing is ever guessed: a value that no given stack hands over stays unknown.
"""

from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    Map,
    Misfit,
    Resource,
    ScenarioNote,
    StackNote,
    Unknown,
    all_of,
    to_text,
)
from cfn_review.naming import put_in_stack
from cfn_review.resolve import Alone, Resolver, name_with_gaps
from cfn_review.sam import expand
from cfn_review.scenarios import Scenario, ScenarioError, build_scenario, is_list, may_be_secret
from cfn_review.template import Parameter, RawResource, Template, TemplateError
from cfn_review.uses import may_mention

NESTED = {
    "AWS::CloudFormation::Stack": "TemplateURL",
    "AWS::Serverless::Application": "Location",
}
"""The types that contain another template, and the setting that says which."""
TEMPLATE_MISSING = "{} is a nested stack whose template was not given"
MAX_STACKS = 500
"""Against endless nesting. AWS has published systems of more than 100, which take 2 seconds."""


@dataclass(frozen=True)
class GivenStack:
    """A template that the user gave, and what they said about it."""

    label: str
    """How the report calls it."""
    template: Template
    file: str
    stack_name: str | None = None
    """The name of the stack in AWS, when the user knows it. Exports often contain it."""
    values: Mapping[str, str] = field(default_factory=dict)
    connections: Mapping[str, Sequence[str]] = field(default_factory=dict)
    """Parameters that get `stack.Name` from another stack: one, or several for a list."""


def join(given: Sequence[GivenStack], scenario: str = "") -> Architecture:
    """Everything the stacks build together, in one region of one account."""
    try:
        return _System(given, scenario).run()
    except RecursionError:
        raise TemplateError("the stacks depend on each other in a very long chain") from None


class _Stack(Alone):
    """One stack in the system: the place where its resolver asks for what comes from outside."""

    def __init__(
        self, system: "_System", given: GivenStack, label: str, parent: "_Stack | None"
    ) -> None:
        self.system = system
        self.given_stack = given
        self.label = label
        self.parent = parent
        self.stack_name = None if parent else given.stack_name
        self.children: dict[str, _Stack] = {}
        values = {} if parent else given.values
        plain = build_scenario(given.template, values)
        self.scenario = Scenario(
            {f"{label}/{name}": value for name, value in plain.values.items()},
            tuple(f"{label}/{name}" for name in plain.changed),
            system.scenario,
        )
        self.template = put_in_stack(system.expanded[given.label], label, given.file)
        self.resolver = Resolver(self.template, self.scenario, self)
        self.needs: set[str] = set()
        """The stacks that must exist before this one."""

    @property
    def raw(self) -> RawResource | None:
        """The resource in the parent that makes this stack."""
        return self.parent.template.resources[self.label] if self.parent else None

    @property
    def exists(self) -> Answer:
        if self.parent is None or self.raw is None:
            return True
        return all_of([self.parent.exists, self.parent.resolver.exists(self.raw)])

    def given(self, parameter: str) -> Any:
        return self.system.once(("given", parameter), lambda: self._given(parameter))

    def _given(self, parameter: str) -> Any:
        name = parameter.rpartition("/")[2]
        if self.parent and self.raw:
            values = self.raw.properties.get("Parameters")
            if isinstance(values, Map) and name in values:
                resolver = self.parent.resolver
                with resolver.under(resolver.exists(self.raw)):
                    return resolver.value(values[name])
            if values is not None and not _is_plain(values):
                return Unknown("its parameters are chosen at deploy time")
            return ABSENT
        sources = self.given_stack.connections.get(name)
        if sources is None:
            return ABSENT
        found = [self._connected(source) for source in sources]
        return found[0] if len(found) == 1 else self.resolver.concatenate("the list", ",", found)

    def _connected(self, source: str) -> Any:
        stack, _, name = source.partition(".")
        owner = self.system.stacks[stack]
        self.needs.add(stack)
        full = f"{stack}/{name}"
        return self.system.read(owner, name) if full in owner.template.outputs else owner.at(name)

    def imported(self, name: Any) -> Any:
        return self.system.imported(self, name)

    def output_of(self, logical_id: str, name: str) -> Any:
        child = self.children.get(logical_id)
        if child is None:
            return ABSENT
        self._check_output(child, name)
        return self.system.read(child, name)

    def _check_output(self, child: "_Stack", name: str) -> None:
        full, file = f"{child.label}/{name}", child.given_stack.file
        if _may_change(self, child):
            return
        if full not in child.template.outputs:
            text = f"{self.label} reads the output {name}, which {file} doesn't have"
        elif child.resolver.output_exists(full) is False:
            text = f"{self.label} reads the output {name}, which a condition in {file} leaves out"
        else:
            return
        answer = all_of([True, *self.resolver.only_if])
        known = self.system.misfits.get((child.label, name))
        if known is None or answer is True:
            self.system.misfits[child.label, name] = child._misfit((), text, answer)

    def misfits(self, given: Any) -> Iterator[Misfit]:
        """What the parent hands over and this template can't take, or the other way around."""
        if not (isinstance(given, Map) or given is ABSENT):
            return
        if _may_change(self, self.parent):
            return
        values = given if isinstance(given, Map) else {}
        file, parameters = self.given_stack.file, self.given_stack.template.parameters
        forgotten = [n for n, p in parameters.items() if n not in values and p.default is None]
        if forgotten:
            names = ", ".join(forgotten)
            yield self._misfit(("Parameters",), f"{file} needs a value for {names}, but gets none")
        for name, value in values.items():
            path, parameter = ("Parameters", name), parameters.get(name)
            if parameter is None:
                yield self._misfit(path, f"{file} has no parameter {name}")
            elif not _is_allowed(value, parameter):
                yield self._misfit(
                    path, f"{file} doesn't allow this value for {name}{_only(parameter)}"
                )

    def _misfit(self, path: tuple[str, ...], text: str, answer: Answer = True) -> Misfit:
        return Misfit(self.label, path, text, answer, self.label in self.system.unsure)

    def output(self, name: str) -> Any:
        full = f"{self.label}/{name}"
        return self.system.once(("output", full), lambda: self.resolver.output(full))

    def at(self, name: str) -> Any:
        """A resource by its name, or one of its attributes."""
        full = f"{self.label}/{name}"
        return self.resolver.get_att(full) if "." in name else self.resolver.ref(full)

    def family(self) -> Iterator["_Stack"]:
        yield self
        for child in self.children.values():
            yield from child.family()


class _System:
    def __init__(self, given: Sequence[GivenStack], scenario: str) -> None:
        self.given = {stack.label: stack for stack in given}
        self.expanded = {stack.label: expand(stack.template) for stack in given}
        self.scenario = scenario
        self.stacks: dict[str, _Stack] = {}
        self.notes: dict[str, None] = {}
        self.misfits: dict[tuple[str, str], Misfit] = {}
        """Outputs that a parent reads and that its nested stack doesn't have."""
        self.nameless: dict[str, dict[str, None]] = {}
        """Why the name of an import isn't known, each with the stacks that import it."""
        self.missing: dict[str, dict[str, None]] = {}
        """Exports that no given stack has, each with the stacks that import it."""
        self.known: dict[tuple[str, str], Any] = {}
        self.open: set[tuple[str, str]] = set()
        self.exports: dict[str, tuple[_Stack, str]] | None = None
        self.closed: list[tuple[_Stack, str]] = []
        """Nested stacks whose template was not given."""
        self.used: set[str] = set()
        """The outputs that a given stack reads."""
        self.unnamed: list[tuple[_Stack, Unknown]] = []
        """Exports whose name isn't known."""
        self.unsure: set[str] = set()
        """Nested stacks whose template was found by the file name only."""
        self.inside = {label: self._templates_in(label) for label in self.given}
        self._build()
        self._check_connections()

    # --- which stacks there are -----------------------------------------------------------

    def _build(self) -> None:
        nested = {child for inside in self.inside.values() for child in inside.values() if child}
        for label, stack in self.given.items():
            if label not in nested:
                self._add(stack, label, None, ())
            elif stack.values or stack.connections:
                raise ScenarioError(
                    f"{stack.file} is a nested stack, so it gets its values from its parent"
                )
        if not self.stacks:
            raise TemplateError("the templates contain each other, so there is no first one")

    def _add(
        self, given: GivenStack, label: str, parent: _Stack | None, above: tuple[str, ...]
    ) -> _Stack:
        if len(self.stacks) >= MAX_STACKS:
            raise TemplateError(f"more than {MAX_STACKS} stacks")
        stack = self.stacks[label] = _Stack(self, given, label, parent)
        for name, child in self.inside[given.label].items():
            place = f"{label}/{name}"
            if child is None:
                self.closed.append((stack, place))
            elif child in (*above, given.label):
                self.note(f"{place} contains itself, so it was not opened")
            else:
                if self._is_unsure(given, name, self.given[child]):
                    self.unsure.add(place)
                stack.children[place] = self._add(
                    self.given[child], place, stack, (*above, given.label)
                )
        return stack

    def _templates_in(self, label: str) -> dict[str, str | None]:
        """The nested stacks of a template, each with the given file that it is."""
        given, template = self.given[label], self.expanded[label]
        alone = Resolver(template, build_scenario(given.template, given.values))
        return {
            name: self._file_for(alone.value(raw.properties.get(NESTED[raw.type], ABSENT)))
            for name, raw in template.resources.items()
            if raw.type in NESTED
        }

    def _is_unsure(self, parent: GivenStack, name: str, child: GivenStack) -> bool:
        """`https://.../common/main.yaml` may well be another file than `network/main.yaml`."""
        template = self.expanded[parent.label]
        raw = template.resources[name]
        alone = Resolver(template, build_scenario(parent.template, parent.values))
        wanted = _end_of(alone.value(raw.properties.get(NESTED[raw.type], ABSENT)))
        file = _steps(child.file)
        has_folder = len(wanted) > 1 and "." not in wanted[-2] and ":" not in wanted[-2]
        return has_folder and len(file) > 1 and _same_end(wanted, file) == 1

    def _file_for(self, address: Any) -> str | None:
        """Compares from the end: `https://.../network/main.yaml` with `network/main.yaml`."""
        wanted = _end_of(address)
        scores = {label: _same_end(wanted, _steps(g.file)) for label, g in self.given.items()}
        best = max(scores.values())
        found = [label for label, score in scores.items() if score == best]
        return found[0] if best and len(found) == 1 else None

    def _check_connections(self) -> None:
        for stack in self.given.values():
            for parameter, sources in stack.connections.items():
                if parameter not in stack.template.parameters:
                    raise ScenarioError(f"{stack.label} has no parameter {parameter!r}")
                for source in sources:
                    owner, _, name = source.partition(".")
                    if owner not in self.stacks:
                        raise ScenarioError(f"{source!r}: there is no stack {owner!r}")
                    template = self.stacks[owner].template
                    first = f"{owner}/{name.partition('.')[0]}"
                    known = {*template.outputs, *template.resources}
                    if not known & {f"{owner}/{name}", first}:
                        raise ScenarioError(
                            f"{source!r}: {owner} has no output or resource with that name"
                        )

    # --- what goes from one stack to another ----------------------------------------------

    def note(self, text: str) -> None:
        self.notes[text] = None

    def shown(self, name: str) -> str:
        """The name of an export for the report. A part that may be secret stays hidden."""
        for stack in self.stacks.values():
            for parameter in stack.template.parameters.values():
                if may_be_secret(parameter):
                    given = self.known.get(("given", parameter.name), ABSENT)
                    value = stack.scenario.values.get(parameter.name) if given is ABSENT else given
                    if isinstance(value, str) and value:
                        name = name.replace(value, "(hidden)")
        return repr(name)

    def once(self, key: tuple[str, str], work: Callable[[], Any]) -> Any:
        """Work out a value one time. Stacks that need each other for it leave it unknown."""
        if key in self.known:
            return self.known[key]
        if key in self.open:
            return Unknown("the stacks need each other for this value")
        self.open.add(key)
        try:
            value = work()
        finally:
            self.open.discard(key)
        self.known[key] = value
        return value

    def imported(self, user: _Stack, name: Any) -> Any:
        text = name_with_gaps(name)
        exports = self.once(("exports", ""), self._find_exports)
        if isinstance(name, Unknown) and (isinstance(exports, Unknown) or text not in exports):
            self.nameless.setdefault(name.reason, {})[user.label] = None
            return Unknown(name.reason)
        if isinstance(exports, Unknown) or text is None:
            return Unknown("the name of the import is not known")
        if text not in exports:
            self.missing.setdefault(text, {})[user.label] = None
            return Unknown("no given stack exports this value")
        owner, output = exports[text]
        user.needs.add(owner.label)
        return self.read(owner, output)

    def read(self, owner: _Stack, output: str) -> Any:
        self.used.add(f"{owner.label}/{output}")
        return owner.output(output)

    def _find_exports(self, must_be_clear: bool = True) -> dict[str, tuple[_Stack, str]]:
        found: dict[str, tuple[_Stack, str]] = {}
        twice: dict[tuple[str, str], list[str]] = {}
        for stack in self.stacks.values():
            if stack.exists is False:
                continue
            for full, body in stack.template.outputs.items():
                export = body.get("Export") if isinstance(body, Map) else None
                if not isinstance(export, Map) or stack.resolver.output_exists(full) is False:
                    continue
                name = stack.resolver.value(export.get("Name"))
                text = name_with_gaps(name)
                if isinstance(name, Unknown) and text is None:
                    self.unnamed.append((stack, name))
                elif text in found:
                    other = found[text][0].label
                    who = f"{other} and {stack.label} both export {self.shown(text)}"
                    if other == stack.label:
                        who = f"{other} exports {self.shown(text)} twice"
                    if must_be_clear:
                        raise TemplateError(f"{who}, which AWS refuses")
                    twice.setdefault((other, stack.label), []).append(who)
                elif text is not None:
                    found[text] = (stack, full.rpartition("/")[2])
        for first, *more in twice.values():
            others = f" (and {len(more)} more)" if more else ""
            self.note(f"{first}{others}, which AWS refuses in one region")
        return found

    def _check_exports(self) -> None:
        """When no given stack imports anything, nobody has looked at the names yet."""
        if ("exports", "") not in self.known:
            self._find_exports(must_be_clear=False)

    def _missing_exports(self) -> Iterator[str]:
        """One line for each export: many stacks often need the same one."""
        for reason, users in self.nameless.items():
            yield f"{_import(users)} a value whose name is not known: {reason}"
        for text, users in self.missing.items():
            hint = self._hint(text)
            yield f"{_import(users)} {self.shown(text)}, which no given stack exports{hint}"

    def _hint(self, wanted: str) -> str:
        """Which name of a stack would make an import fit. Only a hint: nothing uses it."""
        if self.shown(wanted) != repr(wanted):
            return ""  # the name of the stack would be the part that may be secret
        for stack, name in self.unnamed:
            if stack.parent or stack.stack_name or "AWS::StackName" not in name.reason:
                continue
            if len(name.pieces) != 2:
                continue
            before, after = name.pieces
            if wanted.startswith(before) and wanted.endswith(after):
                middle = wanted[len(before) : len(wanted) - len(after)]
                if middle:
                    return f". It would fit if the stack of {stack.label} is called {middle!r}"
        return ""

    # --- the result -----------------------------------------------------------------------

    def run(self) -> Architecture:
        stacks = [stack for stack in self.stacks.values() if stack.exists is not False]
        parts = {stack.label: stack.resolver.run() for stack in stacks}
        for stack in stacks:
            for output in stack.template.outputs:
                stack.output(output.rpartition("/")[2])  # the last imports that nobody asked for
        self._check_exports()
        for stack, place in self.closed:
            if stack.label in parts and place in parts[stack.label].resources:
                self.note(TEMPLATE_MISSING.format(place))
        joined = frozenset(name for stack in stacks for name in stack.children)
        handed_out: set[str] = set()
        read = set(self.used)
        for stack in stacks:
            for name, body in stack.template.outputs.items():
                # Only the parent can read what a nested stack doesn't export. And what one of these
                # stacks reads is there for that stack, not for somebody we don't know.
                exported = stack.parent is None or (isinstance(body, Map) and "Export" in body)
                if exported and name not in read:
                    handed_out.update(may_mention(stack.output(name.rpartition("/")[2])))
        return Architecture(
            resources=self._in_order(stacks, parts),
            left_out=[item for part in parts.values() for item in part.left_out],
            conditions={k: v for part in parts.values() for k, v in part.conditions.items()},
            generated={k: v for part in parts.values() for k, v in part.generated.items()},
            scenario=ScenarioNote(
                [name for part in parts.values() for name in part.scenario.changed],
                {k: v for part in parts.values() for k, v in part.scenario.deciding.items()},
                self.scenario,
                {k: v for part in parts.values() for k, v in part.scenario.values.items()},
            ),
            written=[item for part in parts.values() for item in part.written],
            handed_out=frozenset(handed_out),
            joined=joined,
            stacks=[
                StackNote(
                    s.label,
                    s.given_stack.file,
                    s.parent.label if s.parent else "",
                    tuple(sorted(s.needs)),
                )
                for s in stacks
            ],
            notes=[*self.notes, *self._missing_exports()],
            misfits=[
                *(misfit for misfit in self.misfits.values() if misfit.stack in parts),
                *(
                    misfit
                    for stack in stacks
                    if stack.parent
                    for misfit in stack.misfits(
                        parts[stack.parent.label].resources[stack.label].get("Parameters")
                    )
                ),
            ],
        )

    def _in_order(
        self, stacks: Sequence[_Stack], parts: Mapping[str, Architecture]
    ) -> dict[str, Resource]:
        """All resources. Each also waits for the stacks that its own stack needs."""
        own = {label: frozenset(part.resources) for label, part in parts.items()}
        family = {
            stack.label: frozenset().union(*(own.get(s.label, frozenset()) for s in stack.family()))
            for stack in stacks
        }
        first: dict[str, set[str]] = defaultdict(set)
        for stack in stacks:
            for needed in stack.needs:
                first[stack.label] |= family.get(needed, frozenset())
            if stack.raw:
                first[stack.label] |= stack.raw.waits_for
        result: dict[str, Resource] = {}
        for stack in stacks:
            for name, resource in parts[stack.label].resources.items():
                waits = resource.waits_for | first[stack.label] | family.get(name, frozenset())
                result[name] = replace(resource, waits_for=waits)
        return result


def _is_plain(values: Any) -> bool:
    return isinstance(values, Map) and not any(k == "Ref" or k.startswith("Fn::") for k in values)


def _may_change(*stacks: _Stack | None) -> bool:
    """Whether a macro or a loop may still add or change something in one of these templates."""
    templates = [stack.given_stack.template for stack in stacks if stack]
    return any(template.generated or template.rewritten for template in templates)


def _is_allowed(value: Any, parameter: Parameter) -> bool:
    """False only when the value is known and its template refuses it."""
    text = to_text(value)
    if text is None or not parameter.allowed_values or parameter.type.startswith("AWS::SSM"):
        return True
    items = [item.strip() for item in text.split(",")] if is_list(parameter) else [text]
    allowed = {_as_number(value) for value in parameter.allowed_values}
    return {_as_number(item) for item in items} <= allowed


def _only(parameter: Parameter) -> str:
    """What is allowed. The value itself isn't shown, as it may be a secret."""
    allowed = parameter.allowed_values
    return "" if parameter.no_echo or len(allowed) > 6 else f", only {', '.join(allowed)}"


def _as_number(text: str) -> str | float:
    """`1.10` and `1.1` may be the same value, depending on the quotes. Then nothing is said."""
    try:
        return float(text)
    except ValueError:
        return text


def _end_of(address: Any) -> list[str]:
    """The steps of a `TemplateURL`, as far back as they are known."""
    known = address.pieces[-1:] if isinstance(address, Unknown) else (to_text(address),)
    return _steps((known[0] or "").split("?")[0]) if known else []


def _steps(path: str) -> list[str]:
    return [step for step in path.split("/") if step not in ("", ".", "..")]


def _same_end(wanted: list[str], file: list[str]) -> int:
    count = 0
    for one, other in zip(reversed(wanted), reversed(file), strict=False):
        if one != other:
            break
        count += 1
    return count


def _import(users: Mapping[str, None]) -> str:
    """`a, b and 4 more import`."""
    names = list(users)
    if len(names) == 1:
        return f"{names[0]} imports"
    if len(names) > 3:
        names[2:] = [f"{len(names) - 2} more"]
    return f"{', '.join(names[:-1])} and {names[-1]} import"
