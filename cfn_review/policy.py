"""How much findings matter. Rules state facts; this file judges them.

Exceptions come first, then the profile, and the first match decides. Nothing disappears:
an accepted finding moves to its own list, with the reason.
"""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from enum import Enum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from cfn_review.model import Decision, Finding, Map, Review, Seq, Severity
from cfn_review.template import TemplateError, read_file, read_yaml

EXCEPTIONS_FILE = ".cfn-review-exceptions.yaml"
KEYS = {"match", "resource", "action", "to", "reason"}


class Verdict(Enum):
    NOT_READY = "Not ready"
    READY_WITH_FIXES = "Ready with fixes"
    READY = "Ready"
    INCOMPLETE = "Not fully checked"
    """A rule failed, so nobody knows whether it's ready."""


@dataclass(frozen=True)
class Adjustment:
    """One exception, or one line of a profile."""

    match: str
    reason: str
    resource: str | None = None
    to: Severity | None = None
    """The lower severity, or None to accept the finding."""

    def applies_to(self, finding: Finding) -> bool:
        return fnmatchcase(finding.rule.id, self.match) and (
            self.resource is None or self.resource == finding.resource
        )


# What each profile relaxes. A rule that needs an entry adds it here, with the reason.
PROFILES: dict[str, tuple[Adjustment, ...]] = {
    "production": (),
    "personal": (
        Adjustment(
            "REL-002",
            "one NAT gateway is a reasonable way to save money in a personal project",
            to=Severity.INFO,
        ),
    ),
    # A lab stack is deleted soon after use, and what counts most is the small budget. So findings
    # about wasted money stay as they are, and so does security, except where the lab is in the way.
    "learner-lab": (
        Adjustment(
            "SEC-005",
            "HTTPS needs a certificate for a domain you control, which a lab usually doesn't have",
            to=Severity.MEDIUM,
        ),
        Adjustment(
            "REL-002",
            "a NAT gateway costs money between lab sessions too, so one is a sensible choice",
            to=Severity.INFO,
        ),
        Adjustment(
            "REL-005",
            "a lost event does little harm in a lab",
            to=Severity.LOW,
        ),
        Adjustment(
            "REL-006",
            "a lab stack is usually deleted before a replacement is needed",
            to=Severity.INFO,
        ),
        Adjustment(
            "OPS-001",
            "nobody depends on a lab stack at night",
            to=Severity.INFO,
        ),
        Adjustment(
            "OPS-002",
            "a lab stack is often deployed anew instead of updated",
            to=Severity.LOW,
        ),
        Adjustment(
            "COST-002",
            "a few days of logs cost almost nothing",
            to=Severity.INFO,
        ),
        Adjustment(
            "COST-003",
            "old file versions cost almost nothing in a few days",
            to=Severity.INFO,
        ),
        Adjustment(
            "OPS-005",
            "nobody depends on a lab stack at night",
            to=Severity.INFO,
        ),
        Adjustment(
            "REL-021",
            "a lab database holds practice data, and it is made and deleted faster without backups",
            to=Severity.LOW,
        ),
        Adjustment(
            "REL-031",
            "a lab stack is meant to be deleted completely, and a snapshot would cost money",
            to=Severity.INFO,
        ),
        Adjustment(
            "REL-022",
            "a second node costs as much as the first, and a lab has no users who would notice",
            to=Severity.INFO,
        ),
        Adjustment(
            "REL-023",
            "a short outage during a deployment disturbs nobody in a lab",
            to=Severity.LOW,
        ),
    ),
}
DEFAULT_PROFILE = "production"


def verdict(review: Review) -> Verdict:
    """One for everything: stacks that need each other are only ready together."""
    if reaches(review, Severity.HIGH):
        return Verdict.NOT_READY
    if review.crashes:
        return Verdict.INCOMPLETE
    return Verdict.READY_WITH_FIXES if reaches(review, Severity.MEDIUM) else Verdict.READY


def reaches(review: Review, level: Severity) -> bool:
    """Whether an open finding is at this severity or worse."""
    return any(finding.severity.rank <= level.rank for finding in review.findings)


def apply_policy(review: Review, exceptions: Sequence[Adjustment], profile: str) -> Review:
    sources = [("exception", a) for a in exceptions]
    sources += [(f"profile {profile}", a) for a in PROFILES[profile]]
    judged = [_judge(finding, sources) for finding in review.findings]
    return replace(
        review,
        profile=profile,
        findings=sorted((f for f, accepted in judged if not accepted), key=Finding.sort_key),
        accepted=sorted((f for f, accepted in judged if accepted), key=Finding.sort_key),
    )


def _judge(finding: Finding, sources: Sequence[tuple[str, Adjustment]]) -> tuple[Finding, bool]:
    """The finding after the first adjustment that applies, and whether it is accepted."""
    for source, adjustment in sources:
        if not adjustment.applies_to(finding):
            continue
        decision = Decision(source, adjustment.reason, finding.severity)
        if adjustment.to is None:
            return replace(finding, decision=decision), True
        if adjustment.to.rank <= finding.severity.rank:
            return finding, False  # already this low: an exception never raises a severity
        return replace(finding, severity=adjustment.to, decision=decision), False
    return finding, False


# --- the exceptions file ------------------------------------------------------------------


def load_exceptions(path: Path) -> list[Adjustment]:
    root = read_yaml(read_file(path))
    if not isinstance(root, Map) or set(root) != {"rules"}:
        raise TemplateError("expected one list named 'rules'")
    rules = root["rules"]
    if rules is None:
        return []
    if not isinstance(rules, Seq):
        raise TemplateError("'rules' must be a list", root.lines["rules"])
    return [_exception(entry, line) for entry, line in zip(rules, rules.lines, strict=True)]


def _exception(entry: Any, line: int) -> Adjustment:
    if not isinstance(entry, Map):
        raise TemplateError("an exception must have named values", line)
    for key in entry:
        if key not in KEYS:  # a misspelled 'resource' would silently cover every resource
            raise TemplateError(f"unknown key {key!r} in an exception", entry.lines[key])
    match, reason = _text(entry, "match", line), _text(entry, "reason", line)
    resource = _text(entry, "resource", line) if "resource" in entry else None
    return Adjustment(match, reason, resource, _target(entry, line))


def _text(entry: Map, key: str, line: int) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TemplateError(f"an exception needs {key!r}", line)
    return value.strip()


def _target(entry: Map, line: int) -> Severity | None:
    action = _text(entry, "action", line)
    if action == "suppress":
        if "to" in entry:
            raise TemplateError("'to' only goes with the action 'downgrade'", line)
        return None
    if action != "downgrade":
        raise TemplateError("the action must be 'suppress' or 'downgrade'", line)
    try:
        return Severity(_text(entry, "to", line))
    except ValueError:
        names = ", ".join(severity.value for severity in Severity)
        raise TemplateError(f"'to' must be one of: {names}", line) from None
