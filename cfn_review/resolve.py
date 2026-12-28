"""Turn a template and a scenario into resources with real values.

Every value ends up known, Unknown (with a reason) or absent. A link to a resource is a known
link even though the ID behind it exists only after deployment.
"""

import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    AttributeRef,
    LeftOut,
    Map,
    Resource,
    ResourceRef,
    ScenarioNote,
    Seq,
    Unknown,
    Zone,
    ZoneList,
    all_of,
    any_of,
    negate,
    target_of,
    to_text,
)
from cfn_review.sam import expand
from cfn_review.scenarios import Scenario, is_list, may_be_secret
from cfn_review.template import PLACEHOLDER, RawResource, Template, TemplateError
from cfn_review.uses import written_names

MAX_CONDITION_CHAIN = 100
MAX_EXPANSION = 5_000_000  # characters and list items: a tiny template can ask for gigabytes


class Alone:
    """What a stack learns from the stacks around it. This one has none; `join.py` has more."""

    stack_name: str | None = None

    @property
    def exists(self) -> Answer:
        return True

    def given(self, parameter: str) -> Any:
        """The value that another stack hands to a parameter, or ABSENT."""
        return ABSENT

    def imported(self, name: Any) -> Any:
        return Unknown("the tool can't work out Fn::ImportValue")

    def output_of(self, logical_id: str, name: str) -> Any:
        """An output of a nested stack, or ABSENT when its template isn't here."""
        return ABSENT


def resolve(template: Template, scenario: Scenario) -> Architecture:
    try:
        return Resolver(expand(template), scenario).run()
    except RecursionError:
        raise TemplateError("nested too deeply") from None


class Resolver:
    def __init__(
        self, template: Template, scenario: Scenario, outside: Alone | None = None
    ) -> None:
        self.outside = outside or Alone()
        self.template = template
        self.scenario = scenario
        self.conditions: dict[str, Answer] = {}
        self.open_conditions: list[str] = []
        self.only_if: list[Unknown] = []
        """The undecided conditions around the value that is being worked out."""
        self.lists: dict[str, Seq] = {}
        self.expansion = 0
        self.deciding: set[str] = set()
        self.functions: dict[str, Callable[[Any], Any]] = {
            "Ref": self.ref,
            "Fn::GetAtt": self.get_att,
            "Fn::Sub": self.sub,
            "Fn::Join": self.join,
            "Fn::Select": self.select,
            "Fn::FindInMap": self.find_in_map,
            "Fn::GetAZs": self.get_azs,
            "Fn::If": self.choose,
            "Fn::ImportValue": lambda name: self.outside.imported(self.value(name)),
            "Fn::Split": self.split,
        }

    def run(self) -> Architecture:
        for name in self.template.conditions:
            self.condition(name)
        resources: dict[str, Resource] = {}
        left_out: list[LeftOut] = []
        for raw in self.template.resources.values():
            exists = self.exists(raw)
            if exists is False:
                left_out.append(LeftOut(raw.logical_id, str(raw.condition), raw.line))
                continue
            self.only_if = [exists] if isinstance(exists, Unknown) else []
            properties = self.value(raw.properties)
            if properties is ABSENT:  # the whole block is `!Ref AWS::NoValue`
                properties = Map(raw.line)
            elif not isinstance(properties, (Map, Unknown)):  # such as `!Ref Other`
                properties = Unknown("its properties are not readable")
            policy = self.value(raw.update_policy)
            resources[raw.logical_id] = Resource(
                raw.logical_id,
                raw.type,
                properties,
                all_of([self.outside.exists, exists]),
                raw.line,
                policy,
                raw.waits_for,
                raw.deletion_policy,
            )
        self.only_if = []
        return Architecture(
            resources,
            left_out,
            self.conditions,
            self.template.generated,
            self.scenario_note(),
            self.written(),
            frozenset(n for body in self.template.outputs.values() for n in written_names(body)),
        )

    def written(self) -> list[Resource]:
        parameters = [
            Resource(p.name, "Parameter", p.body, True, p.line)
            for p in self.template.parameters.values()
        ]
        resources = [
            Resource(raw.logical_id, raw.type, raw.properties, True, raw.line)
            for raw in self.template.resources.values()
        ]
        outputs = self.template.outputs
        return [
            *parameters,
            *resources,
            *(
                Resource(name, "Output", body, True, outputs.lines[name])
                for name, body in outputs.items()
                if isinstance(body, Map)
            ),
        ]

    def scenario_note(self) -> ScenarioNote:
        deciding = {}
        for name in sorted(self.deciding):
            hidden = may_be_secret(self.template.parameters[name])
            value = self.scenario.values.get(name)
            deciding[name] = "not set" if value is None else "(hidden)" if hidden else value
            if self.outside.given(name) is not ABSENT:
                deciding[name] = "(from another stack)"
        changed = list(self.scenario.changed)
        secret = {n for n in changed if may_be_secret(self.template.parameters[n])}
        values = {n: "(hidden)" if n in secret else self.scenario.values[n] for n in changed}
        return ScenarioNote(changed, deciding, self.scenario.name, values)

    def exists(self, raw: RawResource) -> Answer:
        return True if raw.condition is None else self.condition(raw.condition)

    def output_exists(self, name: str) -> Answer:
        body = self.template.outputs[name]
        condition = body.get("Condition") if isinstance(body, Map) else None
        return self.condition(condition) if isinstance(condition, str) else True

    def output(self, name: str) -> Any:
        """The value that an output hands to other stacks."""
        body = self.template.outputs.get(name)
        if not isinstance(body, Map):
            return Unknown(f"there is no output {name!r}")
        exists = self.output_exists(name)
        if isinstance(exists, Unknown):
            return exists
        if not exists:
            return Unknown(f"output {name!r} is not created in this scenario")
        with self.under(True):
            value = self.value(body.get("Value"))
        return Unknown(f"output {name!r} has no value") if value is ABSENT else value

    @contextmanager
    def under(self, answer: Answer) -> Iterator[None]:
        """Work something out that another stack asks for, whatever this one is busy with."""
        before, self.only_if = self.only_if, [answer] if isinstance(answer, Unknown) else []
        try:
            yield
        finally:
            self.only_if = before

    def spend(self, amount: int) -> None:
        self.expansion += amount
        if self.expansion > MAX_EXPANSION:
            raise TemplateError("its functions expand to far too much text")

    # --- values ---------------------------------------------------------------------------

    def value(self, raw: Any) -> Any:
        if isinstance(raw, Map):
            return self.map_or_function(raw)
        if isinstance(raw, Seq):
            return self.items(raw)
        if raw is None:
            return Unknown("the value is empty")
        if isinstance(raw, str) and "{{resolve:" in raw:
            return Unknown("a dynamic reference is read at deploy time")
        return raw

    def map_or_function(self, raw: Map) -> Any:
        functions = [key for key in raw if key == "Ref" or key.startswith("Fn::")]
        if functions and len(raw) == 1:
            return self.call(functions[0], raw[functions[0]])
        if any(key.startswith("Fn::") for key in functions):
            return Unknown(f"{functions[0]} adds content at deploy time")
        result = Map(raw.line)
        for key, child in raw.items():
            value = self.value(child)
            if value is not ABSENT:
                result.put(key, value, raw.lines[key])
        return result

    def items(self, raw: Seq) -> Seq:
        self.spend(len(raw))
        result = Seq(raw.line)
        for child, line in zip(raw, raw.lines, strict=True):
            value = self.value(child)
            if value is not ABSENT:
                result.add(value, line)
        return result

    def call(self, name: str, argument: Any) -> Any:
        function = self.functions.get(name)
        return function(argument) if function else Unknown(f"the tool can't work out {name}")

    def ref(self, name: Any) -> Any:
        if not isinstance(name, str):
            return Unknown("Ref needs a name")
        if name == "AWS::NoValue":
            return ABSENT
        if name == "AWS::StackName" and self.outside.stack_name:
            return self.outside.stack_name
        if name.startswith("AWS::"):
            source = name if name in SAME_EVERYWHERE else ""
            return Unknown(f"{name} depends on where the stack is deployed", source=source)
        if name in self.template.parameters:
            return self.parameter(name)
        return self.link(name, ResourceRef(name))

    def link(
        self, name: str, link: ResourceRef | AttributeRef
    ) -> ResourceRef | AttributeRef | Unknown:
        raw = self.template.resources.get(name)
        if raw is None:
            return Unknown(f"{name!r} is not in the template")
        if self.exists(raw) is False:
            return Unknown(f"{name!r} is not created in this scenario")
        return link

    def parameter(self, name: str) -> Any:
        parameter = self.template.parameters[name]
        if self.open_conditions:
            self.deciding.add(name)
        text = self.scenario.values.get(name)
        given = self.outside.given(name)
        if text is None and given is ABSENT:
            return Unknown(f"parameter {name!r} has no default", source=name)
        if parameter.type.startswith("AWS::SSM::Parameter::Value"):
            return Unknown(f"parameter {name!r} is read from Parameter Store at deploy time")
        if given is not ABSENT:
            return self.parts_of(given, ",", parameter.line) if is_list(parameter) else given
        assert text is not None
        if "{{resolve:" in text:
            return Unknown("a dynamic reference is read at deploy time")
        if not is_list(parameter):
            return text
        if not text:
            return Unknown(f"parameter {name!r} is an empty list")
        if name in self.lists:
            return self.lists[name]
        result = self.lists[name] = Seq(parameter.line)
        for item in text.split(","):
            result.add(item.strip(), parameter.line)
        return result

    def get_att(self, argument: Any) -> Any:
        parts = argument.split(".", 1) if isinstance(argument, str) else argument
        if not isinstance(parts, list) or len(parts) != 2:
            return Unknown("Fn::GetAtt needs a resource and an attribute")
        name, attribute = parts[0], self.value(parts[1])
        if not isinstance(name, str) or not isinstance(attribute, str):
            return Unknown("Fn::GetAtt uses a name that is not known")
        link = self.link(name, AttributeRef(name, attribute))
        if attribute.startswith("Outputs.") and not isinstance(link, Unknown):
            output = self.outside.output_of(name, attribute.removeprefix("Outputs."))
            return link if output is ABSENT else output
        return link

    def sub(self, argument: Any) -> Any:
        text, extra = argument, {}
        if isinstance(argument, Seq) and len(argument) == 2 and isinstance(argument[1], Map):
            text, extra = argument
        if not isinstance(text, str):
            return Unknown("Fn::Sub needs a text")
        parts: list[Any] = []
        known: dict[str, Any] = {}
        end = 0
        for match in PLACEHOLDER.finditer(text):
            parts.append(text[end : match.start()])
            name = match[1].strip()
            if name not in known:
                known[name] = self.placeholder(name, extra)
            parts.append(known[name])
            end = match.end()
        parts.append(text[end:])
        return self.concatenate("Fn::Sub", "", parts)

    def placeholder(self, name: str, extra: dict[str, Any]) -> Any:
        if name.startswith("!"):
            return f"${{{name[1:]}}}"
        if name in extra:
            return self.value(extra[name])
        return self.get_att(name) if "." in name else self.ref(name)

    def join(self, argument: Any) -> Any:
        if not isinstance(argument, Seq) or len(argument) != 2 or not isinstance(argument[0], str):
            return Unknown("Fn::Join needs a delimiter and a list")
        items = self.whole_list(argument[1])
        if isinstance(items, Unknown):
            return items
        if isinstance(items, ZoneList):
            return Unknown("the names of the Availability Zones are known only after deployment")
        return self.concatenate("Fn::Join", argument[0], items)

    def concatenate(self, function: str, delimiter: str, parts: list[Any]) -> Any:
        """Join parts to a text. A link alone stays a link; inside a text it makes it Unknown."""
        meaningful = [part for part in parts if part != ""] if not delimiter else parts
        if len(meaningful) == 1 and isinstance(meaningful[0], (ResourceRef, AttributeRef)):
            return meaningful[0]
        texts = [None if isinstance(part, Unknown) else to_text(part) for part in parts]
        self.spend(sum(len(text or "") for text in texts) + len(delimiter) * len(texts))
        known = [text for text in texts if text is not None]
        if len(known) == len(texts):
            return delimiter.join(known)
        first = parts[texts.index(None)]
        reason = f"{function} contains something known only after deployment"
        return Unknown(
            first.reason if isinstance(first, Unknown) else reason,
            _pieces(texts, delimiter),
            tuple(target_of(part) for part, text in zip(parts, texts, strict=True) if text is None),
            tuple(p for n, part in enumerate(parts) for p in ((delimiter, part) if n else (part,))),
        )

    def split(self, argument: Any) -> Any:
        if not isinstance(argument, Seq) or len(argument) != 2 or not isinstance(argument[0], str):
            return Unknown("Fn::Split needs a delimiter and a text")
        return self.parts_of(self.value(argument[1]), argument[0], argument.line)

    def parts_of(self, value: Any, delimiter: str, line: int) -> Seq | Unknown:
        """The items of a text. Links between the delimiters stay links."""
        if isinstance(value, Seq):
            return value
        if value is ABSENT or not delimiter:
            return Unknown("a text and a delimiter were expected")
        items: list[list[Any]] = [[]]
        for part in _flat(value):
            text = to_text(part)
            if text is not None:
                first, *others = text.split(delimiter)
                items[-1].append(first)
                items += [[other] for other in others]
            elif isinstance(part, (ResourceRef, AttributeRef)):
                items[-1].append(part)
            else:  # it may contain the delimiter itself
                return part if isinstance(part, Unknown) else Unknown("a text was expected")
        self.spend(len(items))
        result = Seq(line)
        for item in items:
            result.add(self.concatenate("Fn::Split", "", item), line)
        return result

    def select(self, argument: Any) -> Any:
        if not isinstance(argument, Seq) or len(argument) != 2:
            return Unknown("Fn::Select needs a position and a list")
        position = self.value(argument[0])
        if isinstance(position, Unknown):
            return position
        items = self.whole_list(argument[1])
        if isinstance(items, Unknown):
            return items
        text = to_text(position) or ""
        if not re.fullmatch(r"[0-9]{1,9}", text):
            return Unknown("Fn::Select needs a position from 0 and up")
        if isinstance(items, ZoneList):
            return Zone(f"position in the zones of {items.region or 'this region'}", str(int(text)))
        if int(text) >= len(items):
            return Unknown("Fn::Select asks for a position outside the list")
        return items[int(text)]

    def get_azs(self, region: Any) -> ZoneList | Unknown:
        # Both mean the same as an empty text. JSON samples by AWS write null.
        if region is None or region == {"Ref": "AWS::Region"}:
            return ZoneList("")
        value = self.value(region)
        if isinstance(value, Unknown):
            return value
        text = to_text(value)
        return Unknown("Fn::GetAZs needs a region") if text is None else ZoneList(text)

    def whole_list(self, raw: Any) -> list[Any] | ZoneList | Unknown:
        """A list for Join or Select. A removed item would shift the others, so it's Unknown."""
        if isinstance(raw, Seq):
            items = [self.value(child) for child in raw]
            return Unknown("the list has a removed item") if ABSENT in items else items
        value = self.value(raw)
        if isinstance(value, (Seq, ZoneList, Unknown)):
            return value
        return Unknown("a list was expected")

    def find_in_map(self, argument: Any) -> Any:
        if not isinstance(argument, Seq) or len(argument) != 3:
            return Unknown("the tool can't work out this form of Fn::FindInMap")
        value: Any = self.template.mappings
        for raw in argument:
            key = self.value(raw)
            if isinstance(key, Unknown):
                return key
            text = to_text(key)
            if text is None or not isinstance(value, Map) or text not in value:
                return Unknown("Fn::FindInMap asks for a key that is not in the mapping")
            value = value[text]
        return (
            Unknown("Fn::FindInMap needs two keys") if isinstance(value, Map) else self.value(value)
        )

    def choose(self, argument: Any) -> Any:
        if not isinstance(argument, Seq) or len(argument) != 3 or not isinstance(argument[0], str):
            return Unknown("Fn::If needs a condition and two values")
        answer = self.condition(argument[0])
        if not isinstance(answer, Unknown):
            return self.value(argument[1] if answer else argument[2])
        # The same value on both sides is certain, whatever the condition says.
        self.only_if.append(answer)
        first, second = self.value(argument[1]), self.value(argument[2])
        self.only_if.pop()
        if first == second and type(first) is type(second):
            return first
        return Unknown(answer.reason, choices=(first, second))

    # --- conditions -----------------------------------------------------------------------

    def condition(self, name: str) -> Answer:
        if name in self.conditions:
            return self.conditions[name]
        if name not in self.template.conditions:
            return Unknown(f"condition {name!r} is not in the template")
        if name in self.open_conditions or len(self.open_conditions) >= MAX_CONDITION_CHAIN:
            return Unknown("the conditions refer to each other in a loop or a very long chain")
        self.open_conditions.append(name)
        answer = self.test(self.template.conditions[name])
        self.open_conditions.pop()
        self.conditions[name] = answer
        return answer

    def test(self, raw: Any) -> Answer:
        if not isinstance(raw, Map) or len(raw) != 1:
            return Unknown("the condition is not a single test")
        [(name, argument)] = raw.items()
        if name == "Condition" and isinstance(argument, str):
            return self.condition(argument)
        if not isinstance(argument, Seq):
            return Unknown(f"the tool can't work out {name}")
        if name == "Fn::Equals" and len(argument) == 2:
            return self.equals(argument)
        if name == "Fn::Not" and len(argument) == 1:
            return negate(self.test(argument[0]))
        if name == "Fn::And" and argument:
            return all_of([self.test(child) for child in argument])
        if name == "Fn::Or" and argument:
            return any_of([self.test(child) for child in argument])
        return Unknown(f"the tool can't work out {name}")

    def equals(self, argument: Seq) -> Answer:
        values = [self.value(child) for child in argument]
        for value in values:
            if isinstance(value, Unknown):
                return value
        first, second = (to_text(value) for value in values)
        if first is None or second is None:
            return Unknown("Fn::Equals compares something other than single values")
        return first == second


def name_with_gaps(value: Any) -> str | None:
    """`${AWS::Region}-vpc` for a name with a part that isn't known, but is the same in all stacks.
    Two of these names are equal when they're written equal."""
    text = ""
    for part in _flat(value):
        known = to_text(part)
        if known is None:
            if not isinstance(part, Unknown) or not part.source:
                return None
            known = f"${{{part.source}}}"
        text += known
    return text


def _flat(value: Any) -> Iterator[Any]:
    """What a text was made of, down to the parts that are not made of others."""
    if isinstance(value, Unknown) and value.parts:
        for part in value.parts:
            yield from _flat(part)
    else:
        yield value


def _pieces(texts: list[str | None], delimiter: str) -> tuple[str, ...]:
    """The known text around each unknown part: `a-${X}-b` gives `a-` and `-b`."""
    pieces: list[list[str]] = [[]]
    for index, text in enumerate(texts):
        if index:
            pieces[-1].append(delimiter)
        if text is None:
            pieces.append([])
        else:
            pieces[-1].append(text)
    return tuple("".join(piece) for piece in pieces)


SAME_EVERYWHERE = ("AWS::Region", "AWS::AccountId", "AWS::Partition", "AWS::URLSuffix")
"""Not known, but the same for all stacks that are reviewed together."""
