"""The report as one HTML file: it needs no network, no script and no other file."""

from collections.abc import Sequence
from html import escape

from cfn_review import __version__
from cfn_review.model import Finding, Pillar, Review, ScenarioNote, Severity, StackNote
from cfn_review.policy import DEFAULT_PROFILE, Verdict, verdict
from cfn_review.report.shared import (
    MEANING,
    SMALLEST_SCALE,
    VERDICTS,
    Group,
    at,
    changed,
    crashed,
    fix_first,
    grouped,
    printable,
    where,
)

MAX_LENGTH = 300
MANY_VALUES = 3  # more of them get their own part, so that the result stays on top
MANY_STACKS = 8  # more of them are folded, so that the findings aren't far away
MANY_PLACES = 5  # the others are folded, so that the fix isn't far away
PILLARS = "The six areas of the AWS Well-Architected Framework."
EDGES = {  # the colour next to the result
    Verdict.NOT_READY: "critical",
    Verdict.READY_WITH_FIXES: "medium",
    Verdict.INCOMPLETE: "high",
    Verdict.READY: "link",
}
NESTED = " A nested stack is one that another template creates."
ICONS = {
    Severity.CRITICAL: "✖",
    Severity.HIGH: "▲",
    Severity.MEDIUM: "◆",
    Severity.LOW: "●",
    Severity.INFO: "i",
}
STYLE = """
:root { color-scheme: light dark; --page: #f7f7f5; --card: #fff; --ink: #1d1d1b; --soft: #6b6b66;
  --title: #1d1d1b;
  --line: #e2e2dc; --base: #bdbdb4; --code: #f7f7f5; --frame: #cfcfc6; --head: #eeeee9;
  --hover: #e3efe9; --link: #03724a;
  --critical: #c4302b; --high: #cf6527; --medium: #a87a08; --low: #83837b; --info: #83837b;
  --new: #a3470f; }
@media (prefers-color-scheme: dark) { :root { --page: #161615; --card: #1f1f1d; --ink: #c8c8c2;
  --title: #fff; --soft: #9c9c95; --line: #34342f; --base: #54544c; --code: #121211;
  --frame: #46463f;
  --head: #2b2b28; --hover: #22372e; --link: #2fb98a;
  --critical: #e5534b; --high: #fb923c; --medium: #e3b341; --low: #8f8f87; --info: #8f8f87;
  --new: #fb923c; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink);
  font: 15px/1.55 system-ui, sans-serif; overflow-wrap: anywhere; }
main { max-width: 60rem; margin: 0 auto; padding: 2rem 1rem 4rem; }
h1 { font-size: 1.75rem; margin: 0 0 .25rem; } h2 { font-size: 1.25rem; margin: 2.5rem 0 .75rem; }
h3 { font-size: 1rem; margin: 1.25rem 0 .25rem; } p { margin: .35rem 0; }
h1, h2, h3, th, strong, summary, .verdict, .number { color: var(--title); }
a { color: var(--link); } .soft { color: var(--soft); }
.card, details { background: var(--card); border: 1px solid var(--line); border-radius: 8px;
  padding: 1rem 1.25rem; margin: .75rem 0; }
h3.level { font-size: 1.05rem; margin: 1.75rem 0 .6rem; scroll-margin-top: 1rem; }
h3.level .soft { font-size: .9rem; font-weight: 400; margin-left: .5rem; }
.result { border-left-width: 4px; padding: 1.25rem 1.5rem; }
.verdict { font-size: 1.5rem; font-weight: 650; line-height: 1.3; margin: 0; }
.levels { list-style: none; margin: 1.1rem 0 0; padding: 0; }
.levels li { display: grid; grid-template-columns: 6.5rem minmax(4rem, 1fr) 2.5rem minmax(0, 24rem);
  gap: 0 .75rem; align-items: center; padding: .45rem 0; border-top: 1px solid var(--line); }
.levels a { color: inherit; text-decoration: none; } .levels a:hover { text-decoration: underline; }
.levels .icon { margin-right: .35rem; }
.bar { display: block; height: .6rem; border-radius: 0 4px 4px 0; }
.number { text-align: right; font-weight: 600; font-variant-numeric: tabular-nums; }
.levels .soft { font-size: .9rem; padding-left: 1rem; }
.none, .none .number, .levels .none .icon { color: var(--soft); font-weight: 400; }
.first { list-style: none; counter-reset: first; padding: 0; margin: .75rem 0; }
.first li { counter-increment: first; display: grid; grid-template-columns: 1.9rem minmax(0, 1fr);
  padding: .9rem 1.25rem; } .first li + li { border-top: 1px solid var(--line); margin: 0; }
.first li::before { content: counter(first); color: var(--soft); font-size: 1.08rem;
  line-height: 1.35; }
.first a { font-size: 1.08rem; font-weight: 600; line-height: 1.35; }
.first .icon { width: auto; margin-right: .2rem; }
.first p { margin: .15rem 0 0; } .first p.soft { font-size: .9rem; }
.two { display: grid; gap: .75rem; grid-template-columns: repeat(auto-fit, minmax(20rem, 1fr)); }
.two .card { margin: 0; } .two h3 { margin-top: 0; }
.grid { margin-top: .6rem; } .grid tr:last-child > * { border-bottom: 0; }
.grid th { font-weight: 500; } .grid .n { width: 2rem; padding-right: 0; text-align: center;
  font-variant-numeric: tabular-nums; } .grid small { display: block; color: var(--soft); }
.icon { display: inline-block; width: 1.2em; text-align: center; font-style: normal; }
table { border-collapse: collapse; width: 100%; } th { text-align: left; font-weight: 600; }
th, td { border-bottom: 1px solid var(--line); padding: .4rem .5rem .4rem 0; vertical-align: top; }
summary { cursor: pointer; font-weight: 600; } summary .soft { font-weight: 400; }
.fold { padding: 0; overflow: clip; } .finding { border-left-width: 4px; }
.fold > :not(summary) { margin-left: 1.25rem; margin-right: 1.25rem; }
.part { display: grid; grid-template-columns: 7.5rem minmax(0, 1fr); gap: 0 1.25rem;
  padding-top: 1.1rem; scroll-margin-top: 5rem; }
.part:last-child { padding-bottom: 1.2rem; }
.part h3 { margin: 0; color: var(--soft); font-size: .93rem; font-weight: 500; line-height: 1.65; }
.part p { margin: 0; } .part pre { margin: .15rem 0 0; }
.fold > summary { display: grid; grid-template-columns: 1fr auto; padding: .8rem 1.25rem;
  font-size: 1.08rem; line-height: 1.35; list-style: none; }
.fold > summary::-webkit-details-marker { display: none; }
.fold > summary .icon { width: auto; text-align: left; }
.finding > summary { grid-template-columns: 1.9rem 1fr auto; }
.finding > summary .soft { grid-column: 2; }
.fold > summary .soft { font-size: .9rem; margin-top: .1rem; }
.fold > summary::after { content: ""; grid-column: -2; grid-row: 1; width: .5rem; height: .5rem;
  margin: .35rem .2rem 0 1rem; border: solid var(--soft); border-width: 0 2px 2px 0;
  transform: rotate(45deg); }
.fold[open] > summary { background: var(--head); border-bottom: 1px solid var(--line); }
.fold[open] > summary::after { transform: rotate(-135deg); margin-top: .6rem; }
.fold > summary:hover { background: var(--hover); }
.fold > .about { color: var(--soft); margin-top: 1rem; margin-bottom: 0; }
.fold > .about + div, .fold > summary + div:not(.part) { padding: .4rem 0 .5rem; }
.new { color: var(--new); } .fixed { color: var(--link); }
.step .new, .step .fixed { display: inline-block; width: 3.5rem; }
.item { border-bottom: 1px solid var(--line); padding: .8rem 0; }
.item:last-child, .step:last-child { border: 0; } .item p { margin: .1rem 0 0; }
.item .soft { font-size: .9rem; } .item .step { border: 0; padding: 0; }
.place + .place { margin-top: 1.25rem; }
ol > li + li { margin-top: .75rem; }
@media (max-width: 40rem) { .levels li { grid-template-columns: 6.5rem minmax(0, 1fr) 2.5rem; }
  .levels .soft { grid-column: 1 / -1; padding: 0; }
  .two { grid-template-columns: minmax(0, 1fr); }
  h3.level .soft { display: block; margin: .15rem 0 0; }
  .part { grid-template-columns: minmax(0, 1fr); gap: .15rem;
  scroll-margin-top: 8rem; } }
ul, ol { margin: .35rem 0; padding-left: 1.4rem; }
pre { background: var(--code); border: 1px solid var(--frame); border-radius: 6px;
  padding: .85rem 1.1rem; margin: .5rem 0 .75rem; overflow-x: auto; overflow-wrap: normal;
  font: .875rem/1.55 ui-monospace, Consolas, Menlo, monospace; }
.step { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0 1.5rem;
  border-bottom: 1px solid var(--line); padding: .4rem 0; }
.at { color: var(--soft); font: .85em/1.8 ui-monospace, Consolas, Menlo, monospace; }
""" + "".join(
    f".{s.value} .bar {{ background: var(--{s.value}); }}"
    f" .finding.{s.value} {{ border-left-color: var(--{s.value}); }}"
    f" .icon.{s.value} {{ color: var(--{s.value}); }}\n"
    for s in Severity
)
POLICY = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


def render(review: Review) -> str:
    title = f"Review of {_text(review.template)}"
    body = [
        f"<h1>{title}</h1>",
        f'<p class="soft">{_about(review)}</p>',
        _overview(review),
        *_since(review),
        *_first(review),
        *_breakdown(review),
        *_findings(review),
        *_not_checked(review),
        *_accepted(review),
        *_left_out(review),
        *_values(review),
        f'<p class="soft">Made by cfn-review {__version__}, offline. The verdict counts only '
        "the checks in this tool.</p>",
    ]
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n"
        + "\n".join(body)
        + "\n</main>\n</body>\n</html>\n"
    )


def _text(text: str) -> str:
    """Text from the template, unable to become part of the page."""
    text = printable(text)
    return escape(text if len(text) <= MAX_LENGTH else text[:MAX_LENGTH] + "…")


def _fold(title: str, soft: str, about: str, content: str) -> str:
    """A folded part with the same title bar as a finding."""
    soft = f'<span class="soft">{soft}</span>' if soft else ""
    about = f'<p class="about">{about}</p>' if about else ""
    return (
        f'<details class="fold"><summary><span>{title}</span>{soft}</summary>'
        f"{about}<div>{content}</div></details>"
    )


def _step(text: str, right: str = "") -> str:
    right = f'<span class="at">{right}</span>' if right else ""
    return f'<div class="step"><span>{text}</span>{right}</div>'


def _item(title: str, line: int, soft: str, text: str) -> str:
    """Like a small finding: the title, whom it's about, and one sentence."""
    soft = f'<p class="soft">{soft}</p>' if soft else ""
    head = _step(f"<strong>{title}</strong>", _text(at(line)))
    return f'<div class="item">{head}{soft}<p>{text}</p></div>'


def _number(count: int, what: str) -> str:
    return f"{count} {what if count == 1 else what + 's'}"


def _icon(severity: Severity) -> str:
    return f'<i class="icon {severity.value}" aria-hidden="true">{ICONS[severity]}</i>'


# --- the overview -------------------------------------------------------------------------


def _about(review: Review) -> str:
    notes = [_scenario(note) for note in review.scenarios or [review.scenario]]
    if review.profile != DEFAULT_PROFILE:
        notes.append(f"Profile: {_text(review.profile)}")
    return ". ".join(notes)


def _scenario(note: ScenarioNote) -> str:
    text = f"Scenario {_text(note.name)}: default" if note.name else "Default"
    text += " parameters"
    if note.changed:
        text += f", with {', '.join(map(_text, note.changed))} changed"
    if len(note.deciding) > MANY_VALUES:
        text += f'. Conditions depend on <a href="#values">{len(note.deciding)} values</a>'
    elif note.deciding:
        text += f". Conditions depend on: {', '.join(_deciding(note))}"
    return text


def _deciding(note: ScenarioNote) -> list[str]:
    return [f"{_text(name)} = {_text(value) or '(empty)'}" for name, value in note.deciding.items()]


def _overview(review: Review) -> str:
    result = verdict(review)
    missed = len(review.unchecked) + len(review.generated)
    extra = []
    extra += [_text(crashed(crash)) for crash in review.crashes]
    if missed:
        link = '<a href="#not-checked">could not be checked</a>'
        extra.append(f"{missed} {link}, because a value is known only at deploy time")
    if review.not_looked_at:
        extra.append('Some types have no rules: <a href="#not-checked">check them yourself</a>')
    if review.accepted:
        extra.append(f'{len(review.accepted)} <a href="#accepted">accepted</a>')
    notes = "".join(f'<p class="soft">{line}</p>' for line in extra)
    return (
        f'<div class="card result" style="border-left-color:var(--{EDGES[result]})">'
        f'<p class="verdict">{result.value}</p><p>{VERDICTS[result]}</p>{notes}'
        f"{_levels(review)}</div>"
    )


def _levels(review: Review) -> str:
    """One row for each severity: how many, and what it means."""
    numbers = {s: sum(f.severity is s for f in review.findings) for s in Severity}
    most = max([*numbers.values(), SMALLEST_SCALE])
    rows = []
    for severity, number in numbers.items():
        name = f"{_icon(severity)}{severity.value.capitalize()}"
        bar = f'<i class="bar" style="width:{number / most * 100:.1f}%"></i>' if number else ""
        rows.append(
            f'<li class="{severity.value}{"" if number else " none"}">'
            + (f'<a href="#{severity.value}">{name}</a>' if number else f"<span>{name}</span>")
            + f'<span>{bar}</span><span class="number">{number}</span>'
            f'<span class="soft">{MEANING[severity]}</span></li>'
        )
    return f'<ul class="levels">{"".join(rows)}</ul>'


def _since(review: Review) -> list[str]:
    since = review.since
    if not since:
        return []
    fixed = [
        _step(f'<b class="fixed">Fixed</b>{escape(rule.title)}', _text(resource))
        for rule, resource in since.fixed
    ]
    now = [
        _step(f'<b class="{style}">{word}</b>{escape(f.rule.title)}', _text(f.resource))
        for style, word, findings in (
            ("new", "New", since.new),
            ("new", "Worse", since.worse),
            ("fixed", "Milder", since.milder),
        )
        for f in findings
    ]
    if not fixed and not now:
        return [f'<p class="soft">Since the last review: {escape(changed(since))}</p>']
    return [_fold("Since the last review", escape(changed(since)), "", "".join(now + fixed))]


def _first(review: Review) -> list[str]:
    groups = fix_first(review)
    if not groups:
        return []
    items = [
        f'<li><div><a href="#{_anchor(g)}">{escape(g.rule.title)}</a>'
        f'<p class="soft">{_icon(g.severity)} {g.severity.value.capitalize()} · {g.rule.id} · '
        f"{_text(where(g.places))}</p><p>{escape(g.rule.why)}</p></div></li>"
        for g in groups
    ]
    return ["<h2>Fix these first</h2>", f'<ol class="card first">{"".join(items)}</ol>']


def _breakdown(review: Review) -> list[str]:
    """The same findings twice: by pillar and by stack."""
    covered = {rule.pillar for rule in review.rules}
    pillars = [
        (pillar.value, [f for f in review.findings if f.rule.pillar is pillar])
        for pillar in Pillar
        if pillar in covered
    ]
    cards, blocks = [], []
    if review.findings:
        cards.append(
            f'<div class="card"><h3>By pillar</h3><p class="soft">{PILLARS}</p>'
            f"{_grid('Pillar', pillars)}</div>"
        )
    if review.stacks:
        stacks = [
            (
                f"{_text(s.name)}<small>{_text(s.file)}{' (nested)' if s.parent else ''}</small>",
                _inside(review.findings, s),
            )
            for s in review.stacks
        ]
        nested = NESTED if any(s.parent for s in review.stacks) else ""
        text = f'<p class="soft">Reviewed together, in one region of one account.{nested}</p>'
        text += _grid("Stack", stacks)
        if len(stacks) > MANY_STACKS:
            blocks.append(_fold(f"{len(stacks)} stacks", "", "", text))
        else:
            cards.append(f'<div class="card"><h3>By stack</h3>{text}</div>')
    if review.notes:
        steps = "".join(_step(_text(note)) for note in review.notes)
        count = _number(len(review.notes), "connection")
        blocks.append(_fold("Connections that could not be made", count, "", steps))
    if cards:
        blocks.insert(0, f'<div class="two">{"".join(cards)}</div>')
    title = "Where the findings are" if review.findings else "What was reviewed"
    return [f"<h2>{title}</h2>", *blocks] if blocks else []


def _grid(what: str, rows: list[tuple[str, list[Finding]]]) -> str:
    """A table with one column for each severity."""
    head = "".join(
        f'<th class="n" title="{s.value.capitalize()}" aria-label="{s.value.capitalize()}">'
        f"{_icon(s)}</th>"
        for s in Severity
    )
    body = ""
    for name, findings in rows:
        numbers = [sum(f.severity is s for f in findings) for s in Severity]
        cells = "".join(
            f'<td class="n">{n}</td>' if n else '<td class="n none">·</td>' for n in numbers
        )
        body += f"<tr><th>{name}</th>{cells}</tr>"
    return f'<table class="grid"><tr><th>{what}</th>{head}</tr>{body}</table>'


def _inside(findings: list[Finding], stack: StackNote) -> list[Finding]:
    return [f for f in findings if f.resource.rpartition("/")[0] == stack.name]


# --- the details --------------------------------------------------------------------------


def _anchor(group: Group) -> str:
    return f"{group.severity.value}-{group.rule.id}"


def _findings(review: Review) -> list[str]:
    blocks = ["<h2>All findings</h2>"] if review.findings else []
    last = None
    for group in grouped(review):
        if group.severity is not last:
            last = group.severity
            blocks.append(
                f'<h3 class="level" id="{last.value}">{_icon(last)} {last.value.capitalize()}'
                f'<span class="soft">{MEANING[last]}</span></h3>'
            )
        blocks.append(_finding(review, group))
    return blocks


def _finding(review: Review, group: Group) -> str:
    rule, places = group.rule, group.places
    count = f"{len(places)} places" if len(places) > 1 else _text(places[0].resource)
    unseen = {finding.identity for finding in review.since.new} if review.since else set()
    if new := sum(place.identity in unseen for place in places):
        count += f' · <b class="new">{f"{new} new" if len(places) > 1 else "New"}</b>'
    is_open = " open" if group.severity in (Severity.CRITICAL, Severity.HIGH) else ""
    return (
        f'<details class="fold finding {group.severity.value}"{is_open}>'
        f"<summary>{_icon(group.severity)}<span>{escape(rule.title)}</span>"
        f'<span class="soft">{group.severity.value.capitalize()} · {rule.id} · '
        f"{rule.pillar.value} · {count}</span></summary>"
        # A link to something inside opens the finding. A link to the finding itself doesn't.
        + _part("Why it matters", f"<p>{escape(rule.why)}</p>", f' id="{_anchor(group)}"')
        + _part("Location", _places(review, places))
        + _part("Fix", f"<p>{escape(rule.fix)}</p>")
        + _part("Example", f"<pre>{escape(rule.example.strip())}</pre>")
        + _part(
            "Read more", f'<a href="{escape(rule.docs)}" rel="noreferrer">AWS documentation</a>'
        )
        + "</details>"
    )


def _part(title: str, content: str, extra: str = "") -> str:
    """A quiet heading on the left, so that it doesn't blend in with a bold name."""
    return f'<div class="part"{extra}><h3>{title}</h3><div>{content}</div></div>'


def _places(review: Review, places: Sequence[Finding]) -> str:
    """The first ones, and the others folded, so that the fix isn't far away."""
    blocks = [_place(review, place) for place in places]
    first, rest = "".join(blocks[:MANY_PLACES]), blocks[MANY_PLACES:]
    if not rest:
        return first
    title = f"{len(rest)} more {'place' if len(rest) == 1 else 'places'}"
    return f"{first}<details><summary>{title}</summary>{''.join(rest)}</details>"


def _place(review: Review, finding: Finding) -> str:
    steps = [(e.text, at(e.line)) for e in finding.evidence]
    if finding.decision:
        was, why = finding.decision.was.value, finding.decision.reason
        steps.append((f"Lowered from {was} ({finding.decision.source}): {why}", ""))
    if finding.worst_in:
        name = finding.worst_in
        text = f"This is the severity in scenario {name}. In another scenario it's lower"
        steps.append((text, ""))
    only = _only_in(review, finding.scenarios)
    rows = "".join(_step(_text(text), _text(line)) for text, line in steps)
    return (
        f'<div class="place"><strong>{_text(finding.resource)}</strong> '
        f'<span class="at">{_text(at(finding.line))}{only}</span>{rows}</div>'
    )


def _only_in(review: Review, names: tuple[str, ...]) -> str:
    """Nothing when it's true for every scenario."""
    if len(names) == len(review.scenarios):
        return ""
    return f", only in {_text(', '.join(names))}"


def _not_checked(review: Review) -> list[str]:
    items = [
        _item(
            escape(u.rule.title),
            u.line,
            f"{u.rule.id} · {_text(u.resource)}{_only_in(review, u.scenarios)}",
            _text(u.reason),
        )
        for u in review.unchecked
    ]
    items += [
        _item("All rules", line, _text(name), "its content is generated at deploy time")
        for name, line in review.generated.items()
    ]
    types = [_step(_text(n.type), _number(n.count, "resource")) for n in review.not_looked_at]
    if not items and not types:
        return []
    blocks = ['<h2 id="not-checked">Not checked</h2>']
    if items:
        about = (
            "The answer depends on a value that isn't in the template, such as a parameter "
            "without a default. The tool never guesses, so this isn't an error."
        )
        count = _number(len(items), "check")
        blocks.append(_fold("Known only at deploy time", count, about, "".join(items)))
    if types:
        about = "The tool has no rules for these types, so check them yourself."
        count = _number(len(types), "type")
        blocks.append(_fold("Types without rules", count, about, "".join(types)))
    return blocks


def _accepted(review: Review) -> list[str]:
    items = [
        _item(
            escape(f.rule.title),
            f.line,
            f"{f.severity.value.capitalize()} · {f.rule.id} · {_text(f.resource)}"
            f"{_only_in(review, f.scenarios)}",
            f"{_text(f.decision.reason)} ({_text(f.decision.source)})",
        )
        for f in review.accepted
        if f.decision
    ]
    if not items:
        return []
    count = _number(len(items), "finding")
    return [
        '<h2 id="accepted">Accepted</h2>',
        _fold("Findings that somebody accepted", count, "", "".join(items)),
    ]


def _left_out(review: Review) -> list[str]:
    items = [
        _item(
            _text(r.logical_id),
            r.line,
            _text(", ".join(r.scenarios)),
            f"condition {_text(r.condition)} is false",
        )
        for r in review.left_out
    ]
    title = "Not part of every scenario" if review.scenarios else "Not part of this scenario"
    count = _number(len(items), "resource")
    if not items:
        return []
    return [f"<h2>{title}</h2>", _fold("Resources left out", count, "", "".join(items))]


def _values(review: Review) -> list[str]:
    blocks = [
        _fold(
            f"Scenario {_text(n.name)}" if n.name else "Default parameters",
            f"{len(n.deciding)} values",
            "",
            "".join(_step(_text(k), _text(v) or "(empty)") for k, v in n.deciding.items()),
        )
        for n in review.scenarios or [review.scenario]
        if len(n.deciding) > MANY_VALUES
    ]
    if not blocks:
        return []
    text = (
        "Conditions in the templates use these parameters. "
        "With other values, the templates create other resources."
    )
    return [
        '<h2 id="values">Values that decide what is built</h2>',
        f'<p class="soft">{text}</p>',
        *blocks,
    ]
