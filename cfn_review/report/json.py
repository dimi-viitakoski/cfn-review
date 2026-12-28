"""The report for programs. Raise SCHEMA when a change could break a reader."""

import json
from typing import Any

from cfn_review import __version__
from cfn_review.model import Finding, Review, Rule, ScenarioNote, Severity, Since, file_of
from cfn_review.policy import verdict

SCHEMA = 1


def render(review: Review) -> str:
    return json.dumps(_document(review), indent=2) + "\n"


def _document(review: Review) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "tool": {"name": "cfn-review", "version": __version__},
        "template": review.template,
        **_stacks(review),
        "verdict": verdict(review).value,
        "profile": review.profile,
        # One of these two is empty: nobody should take one of several for the whole story.
        "scenario": None if review.scenarios else _only_scenario(review.scenario),
        "scenarios": [{"name": note.name, **_scenario(note)} for note in review.scenarios],
        "counts": {s.value: sum(f.severity is s for f in review.findings) for s in Severity},
        **({"since": _since(review.since)} if review.since else {}),
        "rules": [_rule(rule) for rule in review.rules],
        "findings": [_finding(finding) for finding in review.findings],
        "accepted": [_finding(finding) for finding in review.accepted],
        "failed_rules": [{"rule": c.rule.id, "reason": c.reason} for c in review.crashes],
        "could_not_check": _could_not_check(review),
        "not_looked_at": [
            {"type": n.type, "count": n.count, **_at(n.line)} for n in review.not_looked_at
        ],
        "not_in_scenario": [
            {
                "resource": r.logical_id,
                **_at(r.line),
                "condition": r.condition,
                **_found_in(r.scenarios),
            }
            for r in review.left_out
        ],
    }


def _stacks(review: Review) -> dict[str, Any]:
    """Only there when several stacks are reviewed together."""
    if not review.stacks:
        return {"missing_connections": review.notes} if review.notes else {}
    stacks = [{"name": s.name, "template": s.file, "nested_in": s.parent} for s in review.stacks]
    return {"stacks": stacks, "missing_connections": review.notes}


def _since(since: Since) -> dict[str, Any]:
    """`new` has the ids of findings. Of a fixed one, only the rule and resource are left."""
    if since.problem:
        return {"problem": since.problem}
    return {
        "fixed": [{"rule": rule.id, "resource": resource} for rule, resource in since.fixed],
        "new": ["/".join(finding.identity) for finding in since.new],
        "more_severe": ["/".join(finding.identity) for finding in since.worse],
        "less_severe": ["/".join(finding.identity) for finding in since.milder],
        "from_new_rules": since.new_rules,
        "accepted_or_not_checked_now": since.hidden,
    }


def _at(line: int) -> dict[str, Any]:
    file = file_of(line)
    return {"line": line, "file": file} if file else {"line": line}


def _scenario(note: ScenarioNote) -> dict[str, Any]:
    return {
        "changed": note.changed,
        "values": note.values,
        "conditions_depend_on": note.deciding,
    }


def _only_scenario(note: ScenarioNote) -> dict[str, Any]:
    return {**({"name": note.name} if note.name else {}), **_scenario(note)}


def _found_in(names: tuple[str, ...]) -> dict[str, list[str]]:
    """Only there when the review has several scenarios."""
    return {"scenarios": list(names)} if names else {}


def _rule(rule: Rule) -> dict[str, str]:
    return {
        "id": rule.id,
        "title": rule.title,
        "pillar": rule.pillar.value,
        "severity": rule.severity.value,
        "why": rule.why,
        "fix": rule.fix,
        "example": rule.example.strip("\n"),
        "docs": rule.docs,
    }


def _finding(finding: Finding) -> dict[str, Any]:
    decision = finding.decision
    return {
        "id": "/".join(finding.identity),
        "rule": finding.rule.id,
        "severity": finding.severity.value,
        "resource": finding.resource,
        "path": finding.path,
        **_at(finding.line),
        "evidence": [{**_at(e.line), "text": e.text} for e in finding.evidence],
        "decision": decision
        and {"source": decision.source, "reason": decision.reason, "was": decision.was.value},
        **_found_in(finding.scenarios),
        **({"worst_in": finding.worst_in} if finding.worst_in else {}),
    }


def _could_not_check(review: Review) -> list[dict[str, Any]]:
    """`rule` is null when no rule could look at the resource at all."""
    missed: list[dict[str, Any]] = [
        {
            "rule": u.rule.id,
            "resource": u.resource,
            "path": u.path,
            **_at(u.line),
            "reason": u.reason,
            **_found_in(u.scenarios),
        }
        for u in review.unchecked
    ]
    missed += [
        {
            "rule": None,
            "resource": name,
            "path": "",
            **_at(line),
            "reason": "its content is generated at deploy time",
        }
        for name, line in review.generated.items()
    ]
    return missed
