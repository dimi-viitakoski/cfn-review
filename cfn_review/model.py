"""Shared types. Nothing here knows about YAML, rules or reports."""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Line(int):
    """A line that knows its file, for a review of several templates."""

    file: str

    def __new__(cls, number: int, file: str) -> "Line":
        line = super().__new__(cls, number)
        line.file = file
        return line


def file_of(line: int) -> str:
    """Empty in a review of one template."""
    return line.file if isinstance(line, Line) else ""


class Map(dict[str, Any]):
    """A mapping that remembers the line of each key."""

    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line
        self.lines: dict[str, int] = {}

    def put(self, key: str, value: Any, line: int) -> None:
        self[key] = value
        self.lines[key] = line


class Seq(list[Any]):
    """A list that remembers the line of each item."""

    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line
        self.lines: list[int] = []

    def add(self, value: Any, line: int) -> None:
        self.append(value)
        self.lines.append(line)


def to_text(value: Any) -> str | None:
    """A scalar as CloudFormation compares it (`true` and "true" are equal), else None."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int)):
        return str(value)
    return None


@dataclass(frozen=True)
class Unknown:
    """A value that can't be decided from the template. The reason never contains a value."""

    reason: str
    pieces: tuple[str, ...] = field(default=(), compare=False, repr=False)
    """For a text with unknown parts: the known text before, between and after them.
    For rules to look at, never to print."""
    links: tuple[str | None, ...] = field(default=(), compare=False, repr=False)
    """The resource behind each unknown part, or None. One less than `pieces`."""
    parts: tuple[Any, ...] = field(default=(), compare=False, repr=False)
    """What the text was made of, so that it can be split again."""
    choices: tuple[Any, ...] = field(default=(), compare=False, repr=False)
    """For an `Fn::If` whose condition is not known: the values it can get."""
    source: str = field(default="", compare=False, repr=False)
    """What fills it in, when that gives all stacks the same value: a parameter, or the region."""

    def __bool__(self) -> bool:
        raise TypeError(f"an unknown value was used as yes or no: {self.reason}")


class Absent(Enum):
    """Not set at all, which often means an AWS default applies."""

    ABSENT = "absent"

    def __bool__(self) -> bool:
        return False


ABSENT = Absent.ABSENT


@dataclass(frozen=True)
class ResourceRef:
    """A link to a resource in the same template."""

    logical_id: str


@dataclass(frozen=True)
class AttributeRef:
    """A link to one attribute of a resource, such as its ARN."""

    logical_id: str
    attribute: str


@dataclass(frozen=True)
class ZoneList:
    """The Availability Zones of a region: known to differ, but not by name."""

    region: str
    """Empty for the region the stack is deployed in."""


@dataclass(frozen=True)
class Zone:
    """One Availability Zone. Only two zones of the same kind can be compared."""

    kind: str
    value: str


def target_of(value: Any) -> str | None:
    """The resource a value points to, whether by `Ref` or by one of its attributes."""
    return value.logical_id if isinstance(value, (ResourceRef, AttributeRef)) else None


def as_int(value: Any) -> int | Unknown:
    text = to_text(value)
    if text is not None and re.fullmatch(r"-?[0-9]{1,18}", text):
        return int(text)
    return value if isinstance(value, Unknown) else Unknown("a number is missing or not readable")


def known_int(value: Any) -> int | None:
    """A whole number that is certain, or None."""
    number = as_int(value)
    return None if isinstance(number, Unknown) else number


def as_bool(value: Any) -> bool | Unknown:
    text = (to_text(value) or "").lower()
    if text in ("true", "false"):
        return text == "true"
    return value if isinstance(value, Unknown) else Unknown("true or false was expected")


Answer = bool | Unknown


def all_of(answers: Iterable[Answer]) -> Answer:
    """Yes when all are yes. One certain no decides, whatever is unknown."""
    return _decide(answers, deciding=False)


def any_of(answers: Iterable[Answer]) -> Answer:
    """Yes when one is yes. One certain yes decides, whatever is unknown."""
    return _decide(answers, deciding=True)


def negate(answer: Answer) -> Answer:
    return answer if isinstance(answer, Unknown) else not answer


def _decide(answers: Iterable[Answer], deciding: bool) -> Answer:
    unknown: Unknown | None = None
    for answer in answers:
        if isinstance(answer, Unknown):
            unknown = answer if unknown is None else unknown
        elif answer is deciding:
            return deciding
    return not deciding if unknown is None else unknown


@dataclass(frozen=True)
class Resource:
    """A resource with its functions resolved."""

    logical_id: str
    type: str
    properties: Map | Unknown
    exists: Answer
    line: int
    update_policy: Any = ABSENT
    waits_for: frozenset[str] = frozenset()
    """What it names itself. `uses.created_before` also follows the others."""
    deletion_policy: str | None = None

    @property
    def own_name(self) -> str:
        """Its name in its own template, without the stack."""
        return self.logical_id.rpartition("/")[2]

    def get(self, *path: str | int) -> Any:
        """The value at a path: known, Unknown or ABSENT."""
        value: Any = self.properties
        for step in path:
            if isinstance(value, Unknown):
                return value
            value = _child(value, step)
        return value

    def line_of(self, *path: str | int) -> int:
        """The line of a path, or of the closest thing around it that has one."""
        value: Any = self.properties
        line = self.line
        for step in path:
            if isinstance(value, (Map, Seq)) and _child(value, step) is not ABSENT:
                line = value.lines[step]  # type: ignore[index]
                value = value[step]  # type: ignore[index]
            else:
                break
        return line


def _child(value: Any, step: str | int) -> Any:
    if isinstance(value, Map) and isinstance(step, str):
        return value.get(step, ABSENT)
    if isinstance(value, Seq) and isinstance(step, int) and 0 <= step < len(value):
        return value[step]
    return ABSENT


@dataclass(frozen=True)
class LeftOut:
    """A resource that this scenario doesn't create."""

    logical_id: str
    condition: str
    line: int
    scenarios: tuple[str, ...] = ()
    """The scenarios that leave it out, when there are several."""


@dataclass(frozen=True)
class NotLookedAt:
    """A resource type that no rule knows. Only the checks for every type looked at it."""

    type: str
    lines: dict[str, int]
    """Each resource of this type, with its line."""

    @property
    def count(self) -> int:
        return len(self.lines)

    @property
    def line(self) -> int:
        """Where the first one is."""
        return min(self.lines.values())


@dataclass(frozen=True)
class ScenarioNote:
    """What a reader needs to know about the parameter values. Safe to print."""

    changed: list[str]
    """Parameters given on the command line, by name only."""
    deciding: dict[str, str]
    """Parameters that decide a condition, with a value unless it may be secret."""
    name: str = ""
    """As chosen on the command line. Empty for the only scenario of a plain run."""
    values: dict[str, str] = field(default_factory=dict)
    """What the changed parameters are set to, unless it may be secret."""


@dataclass(frozen=True)
class StackNote:
    """One stack of a review of several."""

    name: str
    file: str
    parent: str = ""
    """The stack that makes this one, for a nested stack."""
    needs: tuple[str, ...] = ()
    """The stacks that it gets values from."""


@dataclass(frozen=True)
class Misfit:
    """Something between a nested stack and its parent that makes the deployment fail."""

    stack: str
    """The resource in the parent that makes the nested stack."""
    path: tuple[str | int, ...]
    text: str
    answer: Answer
    """Unknown when a condition decides whether it happens."""
    maybe_another_file: bool = False
    """The template was found by its file name only, and its folder has another name."""


@dataclass(frozen=True)
class Architecture:
    """What one template builds in one scenario, or several stacks together."""

    resources: dict[str, Resource]
    left_out: list[LeftOut]
    conditions: dict[str, Answer]
    generated: dict[str, int]
    scenario: ScenarioNote
    written: list[Resource]
    """Every parameter, resource and output as written, with functions unresolved, for rules about
    the text itself. The types `Parameter` and `Output` mark what isn't a resource. Nothing is left
    out by a condition."""
    handed_out: frozenset[str] = frozenset()
    """The names in its outputs, which something outside may use."""
    joined: frozenset[str] = frozenset()
    """The nested stacks whose templates are part of this."""
    stacks: list[StackNote] = field(default_factory=list)
    """Only when several stacks are reviewed together."""
    notes: list[str] = field(default_factory=list)
    """Connections between stacks that could not be made."""
    misfits: list[Misfit] = field(default_factory=list)

    _worked_out: dict[str, Any] = field(default_factory=dict, init=False, compare=False, repr=False)

    def once[T](self, name: str, work: Callable[[], T]) -> T:
        """Something that many rules ask for, worked out one time."""
        if name not in self._worked_out:
            self._worked_out[name] = work()
        result: T = self._worked_out[name]
        return result

    def of_type(self, *types: str) -> list[Resource]:
        """In the order of the template, also for several types."""
        known = self.once("types", self._by_type)
        found = [item for kind in dict.fromkeys(types) for item in known.get(kind, [])]
        return [resource for _, resource in (sorted(found, key=_position) if types[1:] else found)]

    def _by_type(self) -> dict[str, list[tuple[int, Resource]]]:
        found: dict[str, list[tuple[int, Resource]]] = {}
        for position, resource in enumerate(self.resources.values()):
            found.setdefault(resource.type, []).append((position, resource))
        return found


def _position(item: tuple[int, Resource]) -> int:
    return item[0]


class Severity(Enum):
    """Most severe first; the order matters."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Pillar(Enum):
    OPERATIONAL_EXCELLENCE = "Operational Excellence"
    SECURITY = "Security"
    RELIABILITY = "Reliability"
    PERFORMANCE_EFFICIENCY = "Performance Efficiency"
    COST_OPTIMIZATION = "Cost Optimization"
    SUSTAINABILITY = "Sustainability"


@dataclass(frozen=True)
class Evidence:
    """One step a reader can check in the template. Never contains a secret."""

    text: str
    line: int


@dataclass(frozen=True)
class Problem:
    """What a rule returns when it can show a problem."""

    resource: Resource
    path: tuple[str | int, ...]
    evidence: tuple[Evidence, ...]
    severity: Severity | None = None
    """Only when it differs from the rule's own severity."""


@dataclass(frozen=True)
class CouldNotCheck:
    """What a rule returns when an unknown value would decide the result."""

    resource: Resource
    path: tuple[str | int, ...]
    unknown: Unknown


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pillar: Pillar
    severity: Severity
    why: str
    fix: str
    example: str
    docs: str
    check: Callable[[Architecture], Iterable[Problem | CouldNotCheck]]
    only_for: str = ""
    """The one profile this rule is for, such as a lab with limits of its own. Empty: for all."""


@dataclass(frozen=True)
class Decision:
    """Why a finding was accepted or lowered, and by what."""

    source: str
    reason: str
    was: Severity


@dataclass(frozen=True)
class Finding:
    rule: Rule
    severity: Severity
    resource: str
    path: str
    line: int
    evidence: tuple[Evidence, ...]
    decision: Decision | None = None
    scenarios: tuple[str, ...] = ()
    """Where it was found, when there are several scenarios."""
    worst_in: str = ""
    """The scenario that this severity and evidence come from, when another one is less severe."""

    def sort_key(self) -> tuple[int, str, int, tuple[str, str, str]]:
        return (self.severity.rank, file_of(self.line), self.line, self.identity)

    @property
    def identity(self) -> tuple[str, str, str]:
        """The same problem has the same identity in every run and scenario."""
        return (self.rule.id, self.resource, self.path)


@dataclass(frozen=True)
class Unchecked:
    rule: Rule
    resource: str
    path: str
    line: int
    reason: str
    scenarios: tuple[str, ...] = ()
    """Where it could not be checked, when there are several scenarios."""

    def sort_key(self) -> tuple[str, int, str, str, str]:
        return (file_of(self.line), self.line, self.rule.id, self.resource, self.path)


@dataclass(frozen=True)
class Crash:
    """A rule that failed while it ran. That is a mistake in this tool, not in the template."""

    rule: Rule
    reason: str
    """What went wrong and where in the code. Never a value from the template."""


@dataclass
class Since:
    """What changed since an earlier review."""

    fixed: list[tuple[Rule, str]] = field(default_factory=list)
    """The rule and the resource."""
    new: list[Finding] = field(default_factory=list)
    worse: list[Finding] = field(default_factory=list)
    """The same problem, but more severe now."""
    milder: list[Finding] = field(default_factory=list)
    hidden: int = 0
    """Gone, but nobody knows whether they are fixed: accepted, or not possible to check now."""
    new_rules: int = 0
    """Found by rules that the earlier review didn't have. The problem itself may be old."""
    problem: str = ""
    """Why the two can't be compared. Then the rest is empty."""


@dataclass(frozen=True)
class Review:
    """Everything a report may show."""

    template: str
    rules: list[Rule]
    findings: list[Finding]
    unchecked: list[Unchecked]
    left_out: list[LeftOut]
    generated: dict[str, int]
    scenario: ScenarioNote
    accepted: list[Finding] = field(default_factory=list)
    """Findings that an exception or the profile accepts, with the reason."""
    not_looked_at: list[NotLookedAt] = field(default_factory=list)
    profile: str = "production"
    path: str = ""
    """The template's path as given on the command line, for programs that open the file."""
    scenarios: list[ScenarioNote] = field(default_factory=list)
    """All scenarios, when there are several. `scenario` is then only the first one."""
    stacks: list[StackNote] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    crashes: list[Crash] = field(default_factory=list)
    since: Since | None = None
    """Only when there is an earlier review to compare with."""
