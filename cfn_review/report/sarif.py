"""The report for code scanning tools, such as GitHub's: SARIF 2.1.0."""

import hashlib
import json
import os
import re
from itertools import takewhile
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

from cfn_review import __version__
from cfn_review.model import Finding, Pillar, Review, Rule, Severity, file_of
from cfn_review.policy import verdict
from cfn_review.report.shared import crashed

SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}
"""GitHub turns these numbers back into critical, high, medium and low."""
SPECIAL = re.compile(r"([\\\[\]])")


def render(review: Review) -> str:
    document = {"$schema": SCHEMA, "version": "2.1.0", "runs": [_run(review)]}
    return json.dumps(document, indent=2) + "\n"


def _run(review: Review) -> dict[str, Any]:
    file = _uri(review.path or review.template)
    positions = {rule.id: index for index, rule in enumerate(review.rules)}
    every = len(review.scenarios)
    results = [_result(f, positions[f.rule.id], file, every) for f in review.findings]
    for finding in review.accepted:
        reason = finding.decision.reason if finding.decision else ""
        suppression = {"kind": "external", "status": "accepted", "justification": reason}
        result = _result(finding, positions[finding.rule.id], file, every)
        results.append({**result, "suppressions": [suppression]})
    return {
        "tool": {
            "driver": {
                "name": "cfn-review",
                "version": __version__,
                "rules": [_rule(rule) for rule in review.rules],
            }
        },
        # Keeps the reports of several templates and projects apart.
        "automationDetails": {"id": f"cfn-review/{_uri(_place(review))}/"},
        "invocations": [
            {
                "executionSuccessful": not review.crashes,
                "toolExecutionNotifications": _not_checked(review, file),
            }
        ],
        "results": results,
        "properties": {"verdict": verdict(review).value, "profile": review.profile},
    }


def _place(review: Review) -> str:
    """The template, or the folder of a project. Its name alone may be that of another one too."""
    if review.path or not review.stacks:
        return review.path or review.template
    folders = [PurePosixPath(stack.file).parent.parts for stack in review.stacks]
    steps = takewhile(lambda step: len(set(step)) == 1, zip(*folders, strict=False))
    folder = [step[0] for step in steps]
    if folder and folder[-1] == review.template:
        return PurePosixPath(*folder).as_posix()
    return PurePosixPath(*folder, review.template).as_posix()


def _uri(file: str) -> str:
    # A name on Linux can be any bytes, and quoting keeps them as they are.
    path = PurePosixPath(file)
    if not path.is_absolute():
        return quote(os.fsencode(path.as_posix()))
    return path.as_uri()


def _rule(rule: Rule) -> dict[str, Any]:
    properties: dict[str, Any] = {"tags": [rule.pillar.value], "severity": rule.severity.value}
    if rule.pillar is Pillar.SECURITY:
        properties["tags"].append("security")
        properties["security-severity"] = SECURITY_SCORES[rule.severity]
    example = rule.example.strip("\n")
    return {
        "id": rule.id,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.why},
        "help": {
            "text": f"{rule.why}\n\nFix: {rule.fix}\n\n{example}",
            "markdown": f"{rule.why}\n\n**Fix:** {rule.fix}\n\n```yaml\n{example}\n```\n\n"
            f"[AWS documentation]({rule.docs})",
        },
        "helpUri": rule.docs,
        "defaultConfiguration": {"level": LEVELS[rule.severity]},
        "properties": properties,
    }


def _result(finding: Finding, position: int, file: str, scenarios: int) -> dict[str, Any]:
    steps = "; ".join(evidence.text for evidence in finding.evidence)
    if len(finding.scenarios) < scenarios:
        steps += f"; only in {', '.join(finding.scenarios)}"
    identity = "/".join(finding.identity)
    properties: dict[str, Any] = {"identity": identity, "severity": finding.severity.value}
    if finding.decision:
        properties["loweredFrom"] = finding.decision.was.value
        properties["loweredBecause"] = finding.decision.reason
    if finding.scenarios:
        properties["scenarios"] = list(finding.scenarios)
    return {
        "ruleId": finding.rule.id,
        "ruleIndex": position,
        "level": LEVELS[finding.severity],
        "message": _message(f"{finding.resource}: {finding.rule.title} ({steps})"),
        "locations": [_location(file, finding.line)],
        "relatedLocations": [
            {"id": number, "message": _message(e.text), **_location(file, e.line)}
            for number, e in enumerate(finding.evidence, start=1)
        ],
        # Under a name of its own. GitHub adds one that it calls `primaryLocationLineHash`, and its
        # upload action warns about every finding that already has another value there.
        "partialFingerprints": {
            "cfnReviewIdentity/v1": hashlib.sha256(identity.encode()).hexdigest()[:16]
        },
        "properties": properties,
    }


def _not_checked(review: Review, file: str) -> list[dict[str, Any]]:
    """Not results: a reader that doesn't know "undecided" would show them as problems."""
    notes: list[dict[str, Any]] = [
        {
            "level": "note",
            "message": _message(f"Could not check {u.resource}: {u.reason}"),
            "locations": [_location(file, u.line)],
            "associatedRule": {"id": u.rule.id},
        }
        for u in review.unchecked
    ]
    notes += [
        {
            "level": "error",
            "message": _message(crashed(crash)),
            "locations": [_location(file, 1)],
            "associatedRule": {"id": crash.rule.id},
        }
        for crash in review.crashes
    ]
    notes += [
        {
            "level": "note",
            "message": _message(f"Could not check {name}: its content is generated at deploy time"),
            "locations": [_location(file, line)],
        }
        for name, line in review.generated.items()
    ]
    notes += [
        {
            "level": "warning",
            "message": _message(
                f"Not looked at: {n.type} ({n.count}), a type without rules, so check it yourself"
            ),
            "locations": [_location(file, n.line)],
        }
        for n in review.not_looked_at
    ]
    if review.notes:  # a note needs a place: the first line of the first template
        first = _location(_uri(review.stacks[0].file) if review.stacks else file, 1)
        notes += [
            {"level": "note", "message": _message(f"Not connected: {n}"), "locations": [first]}
            for n in review.notes
        ]
    return notes


def _location(file: str, line: int) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _uri(own) if (own := file_of(line)) else file},
            "region": {"startLine": max(line, 1)},
        }
    }


def _message(text: str) -> dict[str, str]:
    """Text from the template, unable to add links or placeholders."""
    printable = "".join(c if c.isprintable() else "?" for c in text)
    return {"text": SPECIAL.sub(r"\\\1", printable).replace("{", "{{").replace("}", "}}")}
