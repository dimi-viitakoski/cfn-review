"""The report for people."""

import re
from collections.abc import Iterable

from cfn_review.model import (
    Finding,
    Pillar,
    Review,
    Rule,
    ScenarioNote,
    Severity,
    StackNote,
    file_of,
)
from cfn_review.policy import DEFAULT_PROFILE, verdict
from cfn_review.report.shared import FIRST, changed, counts, crashed, fix_first, printable, where

SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|]|:(?=//)|(?<=www)\.)", re.IGNORECASE)
"""The last two are in addresses, which GitHub turns into links by itself."""
MAX_LENGTH = 200


def render(review: Review) -> str:
    blocks = [
        f"# Review of {clean(review.template)}",
        _summary(review),
        *_since(review),
        _pillars(review),
        *_crashes(review),
        *_stacks(review),
        *_first(review),
        *_findings(review),
        *_accepted(review),
        *_not_checked(review),
        *_left_out(review),
    ]
    return "\n\n".join(blocks) + "\n"


def _since(review: Review) -> list[str]:
    if not review.since:
        return []
    lines = [
        f"- Fixed: {rule.title} ({rule.id}), {clean(resource)}"
        for rule, resource in review.since.fixed
    ]
    for word, findings in (
        ("New", review.since.new),
        ("More severe", review.since.worse),
        ("Less severe", review.since.milder),
    ):
        lines += [f"- {word}: {f.rule.title} ({f.rule.id}), {clean(f.resource)}" for f in findings]
    text = f"**Since the last review:** {changed(review.since)}"
    return [text, "\n".join(lines)] if lines else [text]


def clean(text: str) -> str:
    """Text from the template, unable to add formatting, links or terminal codes."""
    text = printable(text)
    if len(text) > MAX_LENGTH:
        text = text[:MAX_LENGTH] + "…"
    return SPECIAL.sub(r"\\\1", text)


def _summary(review: Review) -> str:
    parts = [f"**{verdict(review).value}**, counting only the checks in this tool"]
    nothing = "nothing open" if review.accepted else "nothing found"
    parts += counts(review.findings) or [nothing]
    if review.accepted:
        parts.append(f"{len(review.accepted)} accepted")
    missed = len(review.unchecked) + len(review.generated)
    if missed:
        parts.append(f"{missed} could not be checked")
    return "\\\n".join([" · ".join(parts), *_not_looked_at(review), *_scenarios(review)])


def _not_looked_at(review: Review) -> list[str]:
    if not review.not_looked_at:
        return []
    types = ", ".join(f"{clean(n.type)} ({n.count})" for n in review.not_looked_at)
    return [
        f"**Types without rules:** {types}. "
        "The tool has no rules for these types, so check them yourself"
    ]


def _scenarios(review: Review) -> list[str]:
    lines = [_scenario(note) for note in review.scenarios or [review.scenario]]
    if review.scenarios:
        lines.append("A finding is in all of these scenarios, unless it says otherwise")
    if review.profile != DEFAULT_PROFILE:
        lines[-1] += f". Profile: {clean(review.profile)}"
    return lines


def _scenario(note: ScenarioNote) -> str:
    name = f" {clean(note.name)}" if note.name else ""
    text = f"Scenario{name}: default parameters"
    if note.changed:
        text += f", with {', '.join(map(clean, note.changed))} changed"
    if note.deciding:
        values = [f"{clean(name)} = {clean(value)}" for name, value in note.deciding.items()]
        text += f". Conditions depend on: {', '.join(values)}"
    return text


def _only_in(review: Review, names: tuple[str, ...]) -> str:
    """Nothing when it's true for every scenario."""
    if len(names) == len(review.scenarios):
        return ""
    return f"only in {', '.join(map(clean, names))}"


def _at(line: int) -> str:
    """With the file, when there are several."""
    file = file_of(line)
    return f"line {line} of {clean(file)}" if file else f"line {line}"


def _stacks(review: Review) -> list[str]:
    notes = "\n".join(f"- {clean(note)}" for note in review.notes)
    missing = ["**Connections that could not be made:**", notes] if notes else []
    if not review.stacks:
        return missing
    rows = ["| Stack | Template | Result |", "|---|---|---|"]
    rows += [
        f"| {clean(s.name)} | {clean(s.file)}{' (nested)' if s.parent else ''} "
        f"| {', '.join(counts(_inside(review.findings, s))) or 'nothing open'} |"
        for s in review.stacks
    ]
    text = "Reviewed together, as stacks in one region of one account."
    return ["\n".join(rows), text, *missing]


def _inside(findings: Iterable[Finding], stack: StackNote) -> list[Finding]:
    return [f for f in findings if f.resource.rpartition("/")[0] == stack.name]


def _pillars(review: Review) -> str:
    rows = ["| Pillar | Result |", "|---|---|"]
    covered = {rule.pillar for rule in review.rules}
    for pillar in Pillar:
        if pillar in covered:
            rows.append(f"| {pillar.value} | {_pillar_result(review, pillar)} |")
    if len(covered) < len(Pillar):
        rows.append(f"| {'Other pillars' if covered else 'All pillars'} | no rules yet |")
    return "\n".join(rows)


def _pillar_result(review: Review, pillar: Pillar) -> str:
    accepted = sum(f.rule.pillar is pillar for f in review.accepted)
    nothing = "nothing open" if accepted else "nothing found"
    parts = counts([f for f in review.findings if f.rule.pillar is pillar]) or [nothing]
    if accepted:
        parts.append(f"{accepted} accepted")
    missed = sum(u.rule.pillar is pillar for u in review.unchecked)
    return ", ".join([*parts, f"{missed} not checked"] if missed else parts)


def _crashes(review: Review) -> list[str]:
    lines = [f"- {clean(crashed(crash))}" for crash in review.crashes]
    return ["## Rules that failed", "\n".join(lines)] if lines else []


def _first(review: Review) -> list[str]:
    """Only in a longer report: in a short one, everything is seen at once."""
    if len({finding.rule.id for finding in review.findings}) <= FIRST:
        return []
    lines = [
        f"{number}. **{group.rule.title}** ({group.severity.value}, {group.rule.id}): "
        f"{clean(where(group.places))}"
        for number, group in enumerate(fix_first(review), start=1)
    ]
    return ["## Fix these first", "\n".join(lines)] if lines else []


def _findings(review: Review) -> list[str]:
    """One explanation per rule, with every place it applies to."""
    blocks: list[str] = []
    explained: set[str] = set()
    for severity in Severity:
        group = [finding for finding in review.findings if finding.severity is severity]
        if group:
            blocks.append(f"## {severity.value.capitalize()}")
        for rule in review.rules:
            places = [finding for finding in group if finding.rule.id == rule.id]
            if places:
                blocks.append(_heading(review, rule, places))
                blocks += [_evidence(review, place) for place in places[1:]]
                blocks += _explanation(rule, rule.id in explained)
                explained.add(rule.id)
    return blocks


def _heading(review: Review, rule: Rule, places: list[Finding]) -> str:
    count = f" ({len(places)} places)" if len(places) > 1 else ""
    return f"### {rule.id} {rule.title}{count}\n{_evidence(review, places[0])}"


def _evidence(review: Review, finding: Finding) -> str:
    steps = "\n".join(f"- L{_at(e.line)[1:]}: {clean(e.text)}" for e in finding.evidence)
    if finding.decision:
        was, source = finding.decision.was.value, clean(finding.decision.source)
        steps += f"\n- Lowered from {was} ({source}): {clean(finding.decision.reason)}"
    if finding.worst_in:
        steps += (
            f"\n- This is the severity in scenario {clean(finding.worst_in)}. "
            "In another scenario it's lower"
        )
    place = f"**{clean(finding.resource)}**, {_at(finding.line)}"
    if limit := _only_in(review, finding.scenarios):
        place += f", {limit}"
    return f"{place}\n\n{steps}"


def _explanation(rule: Rule, already_given: bool) -> list[str]:
    if already_given:
        return [f"**Why it matters and fix:** see {rule.id} above."]
    example = "\n".join(f"    {line}".rstrip() for line in rule.example.strip("\n").splitlines())
    return [
        f"**Why it matters:** {rule.why}",
        f"**Fix:** {rule.fix}",
        example,
        f"[AWS documentation]({rule.docs})",
    ]


def _accepted(review: Review) -> list[str]:
    lines = [
        f"- **{f.rule.id}** {f.rule.title} on {clean(f.resource)}, {_at(f.line)} "
        f"({_joined(f.severity.value, _only_in(review, f.scenarios))}): "
        f"{clean(f.decision.reason)} ({clean(f.decision.source)})"
        for f in review.accepted
        if f.decision
    ]
    return ["## Accepted", "\n".join(lines)] if lines else []


def _not_checked(review: Review) -> list[str]:
    lines = []
    for u in review.unchecked:
        place = _joined(clean(u.resource), _at(u.line), _only_in(review, u.scenarios))
        lines.append(f"- **{u.rule.id}** on {place}: {clean(u.reason)}")
    lines += [
        f"- **All rules** on {clean(name)}, {_at(line)}: its content is generated at deploy time"
        for name, line in review.generated.items()
    ]
    return ["## Could not check", "\n".join(lines)] if lines else []


def _left_out(review: Review) -> list[str]:
    lines = [
        f"- {clean(r.logical_id)}, {_at(r.line)}: condition {clean(r.condition)} is false"
        + (f" in {', '.join(map(clean, r.scenarios))}" if r.scenarios else "")
        for r in review.left_out
    ]
    title = "Not part of every scenario" if review.scenarios else "Not part of this scenario"
    return [f"## {title}", "\n".join(lines)] if lines else []


def _joined(*parts: str) -> str:
    return ", ".join(part for part in parts if part)
