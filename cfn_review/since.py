"""What changed since an earlier review, which is read from its JSON report.

A finding that is gone counts as fixed only when the rule could look again. Otherwise somebody
accepted it, or a value is unknown now, and that is said instead.
"""

import json
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple

from cfn_review.model import Finding, Review, Severity, Since
from cfn_review.template import TemplateError

MOST_BYTES = 50_000_000
UNREADABLE = "its JSON report can't be read"
OTHER_OPTIONS = "it used another profile, scenario or parameter"
OTHER_TEMPLATE = "it was about another template"
OTHER_STACKS = "one of them has a single template and the other has several"


class NotComparable(Exception):
    """The reason, for a person."""


class _Seen(NamedTuple):
    """A finding as far as it can be compared."""

    path: str
    evidence: tuple[str, ...]
    severity: str


type _Key = tuple[str, str]
"""Rule and resource."""


class _Before(NamedTuple):
    findings: dict[_Key, list[_Seen]]
    accepted: dict[_Key, list[_Seen]]
    unknown: set[_Key]
    """What could not be checked. The rule is empty when it's all of them."""
    rules: set[str]
    """Those that ran without a failure."""


def compare(review: Review, file: Path) -> Since:
    """Expects a review after the policy. Only a missing file is an error."""
    try:
        before = _read(file, review)
    except NotComparable as reason:
        return Since(problem=str(reason))
    now, accepted = _by_key(review.findings), _by_key(review.accepted)
    rules = {rule.id: rule for rule in review.rules}
    # What was unknown before too can't be the reason why a finding is gone.
    unknown = _unknown_now(review) - before.unknown
    # A loop stands for resources without names, so any of the missing ones may be in it.
    looped = any(("", name) in unknown for name in review.generated)
    result = Since()
    for key in dict.fromkeys([*before.findings, *now]):
        rule, resource = key
        pairs, gone, more = _match(before.findings.get(key, []), now.get(key, []))
        for old, finding in pairs:
            if (then := Severity(old.severity)) is not finding.severity:
                worse = finding.severity.rank < then.rank
                (result.worse if worse else result.milder).append(finding)
        hidden, gone, _ = _match(gone, accepted.get(key, []))
        result.hidden += len(hidden)
        if rule in rules and gone:
            if looped or unknown & {key, ("", resource), (rule, "")}:
                result.hidden += len(gone)
            else:
                result.fixed += [(rules[rule], resource)] * len(gone)
        _, _, more = _match(before.accepted.get(key, []), more)
        if rule in before.rules:
            result.new += more
        else:
            result.new_rules += len(more)
    order = {rule.id: number for number, rule in enumerate(review.rules)}
    result.fixed.sort(key=lambda f: (f[0].severity.rank, order[f[0].id], f[1]))
    for findings in (result.new, result.worse, result.milder):
        findings.sort(key=Finding.sort_key)
    return result


def _match(
    before: list[_Seen], now: list[Finding]
) -> tuple[list[tuple[_Seen, Finding]], list[_Seen], list[Finding]]:
    """Pairs of the same problem, and what is left on both sides.

    A new item at the front of a list moves the others. So the same evidence decides first, then
    the same path, and the rest is paired in order: a changed problem is still the same one.
    """
    pairs = []
    before, now = list(before), list(now)
    for same in (
        lambda old, new: old.evidence == new.evidence,
        lambda old, new: old.path == new.path,
        lambda old, new: True,
    ):
        for finding in list(now):
            seen = _Seen(finding.path, _texts(finding), "")
            if old := next((old for old in before if same(old, seen)), None):
                pairs.append((old, finding))
                before.remove(old)
                now.remove(finding)
    return pairs, before, now


def _texts(finding: Finding) -> tuple[str, ...]:
    return tuple(evidence.text for evidence in finding.evidence)


def _by_key(findings: Iterable[Finding]) -> dict[_Key, list[Finding]]:
    found: dict[_Key, list[Finding]] = defaultdict(list)
    for finding in findings:
        found[finding.rule.id, finding.resource].append(finding)
    return dict(found)


def _unknown_now(review: Review) -> set[_Key]:
    """Rule and resource, where an empty one means all of them."""
    unknown = {(u.rule.id, u.resource) for u in review.unchecked}
    unknown |= {("", name) for name in review.generated}
    everywhere = [left for left in review.left_out if len(left.scenarios) == len(review.scenarios)]
    unknown |= {("", left.logical_id) for left in everywhere}
    return unknown | {(crash.rule.id, "") for crash in review.crashes}


def _read(file: Path, review: Review) -> _Before:
    try:
        with file.open("rb") as opened:
            data = opened.read(MOST_BYTES + 1)
    except OSError as error:
        raise TemplateError(f"can't read the earlier report: {error.strerror}") from None
    try:
        if len(data) > MOST_BYTES:
            raise ValueError
        report = json.loads(data)
        if report["schema"] != 1 or report["tool"]["name"] != "cfn-review":
            raise ValueError
        if bool(report.get("stacks")) != bool(review.stacks):
            raise NotComparable(OTHER_STACKS)
        if _is_about_another(report, review):
            raise NotComparable(OTHER_TEMPLATE)
        if _options_then(report) != _options_now(review) or _other_values(report, review):
            raise NotComparable(OTHER_OPTIONS)
        failed = {str(rule["rule"]) for rule in report["failed_rules"]}
        return _Before(
            _seen(report["findings"]),
            _seen(report["accepted"]),
            {
                (str(missed["rule"] or ""), str(missed["resource"]))
                for missed in report["could_not_check"]
            },
            {str(rule["id"]) for rule in report["rules"]} - failed,
        )
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise NotComparable(UNREADABLE) from None


def _seen(findings: Any) -> dict[_Key, list[_Seen]]:
    found: dict[_Key, list[_Seen]] = defaultdict(list)
    for finding in findings:
        texts = tuple(str(evidence["text"]) for evidence in finding["evidence"])
        severity = Severity(finding["severity"]).value
        seen = _Seen(str(finding["path"]), texts, severity)
        found[str(finding["rule"]), str(finding["resource"])].append(seen)
    return dict(found)


def _is_about_another(report: dict[str, Any], review: Review) -> bool:
    """Of a project, stacks may come and go, but one of them must be the same."""
    if review.stacks:
        return not {s["name"] for s in report["stacks"]} & {s.name for s in review.stacks}
    return bool(report["template"] != review.template)


def _other_values(report: dict[str, Any], review: Review) -> bool:
    """A value that may be secret isn't in the report, so a change there stays unnoticed."""
    before = report["scenarios"] or [report["scenario"]]
    now = review.scenarios or [review.scenario]
    # Older reports don't have the values.
    return any("values" in b and b["values"] != n.values for b, n in zip(before, now, strict=True))


def _options_then(report: dict[str, Any]) -> Any:
    notes = report["scenarios"] or [{"name": "", **report["scenario"]}]
    return report["profile"], [
        (n["name"], {key: n["conditions_depend_on"].get(key) for key in n["changed"]})
        for n in notes
    ]


def _options_now(review: Review) -> Any:
    return review.profile, [
        (n.name, {key: n.deciding.get(key) for key in n.changed})
        for n in review.scenarios or [review.scenario]
    ]
