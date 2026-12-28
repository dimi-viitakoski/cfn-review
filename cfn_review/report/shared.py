"""What several reports need."""

from collections.abc import Iterable
from typing import NamedTuple

from cfn_review.model import Crash, Finding, Review, Rule, Severity, Since, file_of
from cfn_review.policy import Verdict

FIRST = 3
WORTH_IT = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
SMALLEST_SCALE = 5  # a single finding doesn't fill the chart
VERDICTS = {
    Verdict.NOT_READY: "Fix the critical and high findings before you deploy.",
    Verdict.READY_WITH_FIXES: "It can work, but some real gaps are left.",
    Verdict.INCOMPLETE: "A rule of this tool failed, so something may be missing here.",
    Verdict.READY: "This tool found nothing that you have to fix first.",
}
MEANING = {
    Severity.CRITICAL: "Open to attack, or data may be lost. Fix immediately.",
    Severity.HIGH: "Broken or seriously weak. Fix before you deploy.",
    Severity.MEDIUM: "A real gap. Fix before others rely on it.",
    Severity.LOW: "Good practice. Fix when convenient.",
    Severity.INFO: "Worth knowing. No action needed.",
}


class Group(NamedTuple):
    """One rule with all places that have the same severity."""

    rule: Rule
    severity: Severity
    places: list[Finding]


def printable(text: str) -> str:
    """Text from a template or a file name, unable to control the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def for_terminal(text: str) -> str:
    """GitHub Actions takes a line that starts with `::` as a command."""
    return printable(text).replace("::", ": :")


def grouped(review: Review) -> list[Group]:
    """The most severe first, then in the order of the rules."""
    groups: dict[tuple[Severity, str], Group] = {}
    for finding in review.findings:
        key = (finding.severity, finding.rule.id)
        groups.setdefault(key, Group(finding.rule, finding.severity, [])).places.append(finding)
    severities, rules = list(Severity), [rule.id for rule in review.rules]
    return sorted(
        groups.values(), key=lambda g: (severities.index(g.severity), rules.index(g.rule.id))
    )


def fix_first(review: Review) -> list[Group]:
    """By severity, and then what has the most resources: one fix often helps them all."""
    severities = list(Severity)
    found: list[Group] = []
    for group in sorted(
        (group for group in grouped(review) if group.severity in WORTH_IT),
        key=lambda g: (severities.index(g.severity), -len({f.resource for f in g.places})),
    ):
        if group.rule.id not in [other.rule.id for other in found]:
            found.append(group)
    return found[:FIRST]


def counts(findings: Iterable[Finding]) -> list[str]:
    found = [finding.severity for finding in findings]
    return [f"{found.count(s)} {s.value}" for s in Severity if s in found]


def crashed(crash: Crash) -> str:
    return (
        f"{crash.rule.id} ({crash.rule.title}) failed: {crash.reason}. That is a mistake in this "
        "tool, not in your template. Please report it"
    )


def where(places: list[Finding], limit: int = 3) -> str:
    names = list(dict.fromkeys(place.resource for place in places))
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def at(line: int) -> str:
    """With the file, when there are several."""
    file = file_of(line)
    return f"line {line} of {file}" if file else f"line {line}"


def changed(since: Since) -> str:
    """In a few words, such as `2 fixed, 1 new`."""
    if since.problem:
        return f"can't be compared, because {since.problem}"
    parts = [f"{len(since.fixed)} fixed"] if since.fixed else []
    parts += [f"{len(since.new)} new"] if since.new else []
    parts += [f"{len(since.worse)} more severe"] if since.worse else []
    parts += [f"{len(since.milder)} less severe"] if since.milder else []
    parts += [f"{since.new_rules} from new rules"] if since.new_rules else []
    parts += [f"{since.hidden} accepted or not possible to check now"] if since.hidden else []
    return ", ".join(parts) or "no change"
