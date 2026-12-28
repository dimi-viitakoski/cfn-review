"""What a person needs in the terminal: the result, and the lines to fix first."""

from cfn_review.model import Finding, Review, Severity, Since, file_of
from cfn_review.policy import Verdict, verdict
from cfn_review.report.shared import (
    MEANING,
    SMALLEST_SCALE,
    VERDICTS,
    Group,
    changed,
    crashed,
    fix_first,
    for_terminal,
)
from cfn_review.terminal import SIGNS, heading, paint, started_as, typed, width

PLACES = 3  # of one rule; the report has them all
BAR = 20
INDENT = 12  # of a place, after the sign and the severity
NARROW = 70  # below this, the bars stand without an explanation
SIGN = {
    Verdict.NOT_READY: (SIGNS[Severity.CRITICAL], "critical"),
    Verdict.READY_WITH_FIXES: (SIGNS[Severity.MEDIUM], "medium"),
    Verdict.INCOMPLETE: (SIGNS[Severity.HIGH], "high"),
    Verdict.READY: ("✓", "good"),
}


def render(review: Review) -> str:
    result = verdict(review)
    sign, style = SIGN[result]
    # A file or a program doesn't need the two titles that only divide the screen.
    title = f"{heading('Result')}\n" if width() else ""
    blocks = [f"{title}{paint(f'{sign} {result.value}', style)}  {VERDICTS[result]}"]
    blocks += [f"Rule {for_terminal(crashed(crash))}" for crash in review.crashes]
    if review.findings:
        blocks.append(_levels(review))
    if notes := _notes(review):
        blocks.append("\n".join(paint(note, "soft") for note in notes))
    if review.since:
        blocks.append(_since(review.since))
    first = fix_first(review)
    if first:
        blocks.append(f"{heading('Fix these first')}\n{_first(review, first)}")
        command = f"{for_terminal(started_as())} --explain {first[0].rule.id}"
        title = f"{heading('Next')}\n" if width() else ""
        blocks.append(f"{title}{paint('What a rule means:', 'soft')}  {command}")
    # The start script adds the place of the report: right below, or after an empty line.
    return "\n\n".join(blocks) + ("\n" if first else "\n\n")


def _levels(review: Review) -> str:
    numbers = {s: sum(f.severity is s for f in review.findings) for s in Severity}
    most = max([*numbers.values(), SMALLEST_SCALE])
    lines = []
    for severity, number in numbers.items():
        style = severity.value if number else "soft"
        length = max(1, round(number / most * BAR)) if number else 0
        advice = MEANING[severity].split(". ")[1].rstrip(".")
        advice = "" if 0 < width() < NARROW else f"   {advice[0].lower()}{advice[1:]}"
        lines.append(
            f"{paint(SIGNS[severity], style)} {severity.value.capitalize():<9} "
            f"{paint('█' * length, severity.value)}{' ' * (BAR - length)} "
            f"{paint(f'{number:>3}', 'title' if number else 'soft')}{paint(advice, 'soft')}"
        )
    return "\n".join(lines)


def _since(since: Since) -> str:
    style = "soft"
    if since.new or since.worse:
        style = "high"
    elif since.fixed or since.milder:
        style = "good"
    return f"{paint('Since the last review:', 'title')}  {paint(changed(since), style)}"


def _notes(review: Review) -> list[str]:
    notes = []
    if review.profile != "production":
        notes.append(f"Profile: {review.profile}")
    if missed := len(review.unchecked) + len(review.generated):
        checks = "1 check was" if missed == 1 else f"{missed} checks were"
        notes.append(f"{checks} not possible: a value is known only at deploy time")
    if accepted := len(review.accepted):
        notes.append(f"{accepted} {'finding' if accepted == 1 else 'findings'} accepted")
    return notes


def _first(review: Review, groups: list[Group]) -> str:
    """One line for each place, or the places below the title when the window is narrow."""
    places = {
        group.rule.id: [_place(review, finding) for finding in group.places[:PLACES]]
        for group in groups
    }
    longest = max(len(place) for some in places.values() for place in some)
    title = max(len(group.rule.title) for group in groups)
    wide = not width() or INDENT + longest + 2 + title + 2 + len("PERF-001") <= width()
    lines = []
    for group in groups:
        name = group.severity.value
        level = f"{paint(f'{SIGNS[group.severity]} {name}', name)}{' ' * (10 - len(name))}"
        rule = paint(group.rule.id, "soft")
        if wide:
            lines += [
                f"{level}{place:<{longest}}  {group.rule.title:<{title}}  {rule}"
                for place in places[group.rule.id]
            ]
        else:
            lines.append(f"{level}{group.rule.title}  {rule}")
            lines += [f"{' ' * INDENT}{place}" for place in places[group.rule.id]]
        if (more := len(group.places) - PLACES) > 0:
            lines.append(paint(f"{' ' * INDENT}and {more} more in the full report", "soft"))
    return "\n".join(lines)


def _place(review: Review, finding: Finding) -> str:
    """Written like this, many editors open the line with a click."""
    return for_terminal(f"{typed(file_of(finding.line) or review.path)}:{finding.line}")
