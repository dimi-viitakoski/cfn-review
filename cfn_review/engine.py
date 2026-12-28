"""Find the rules and run them. Knows nothing about any particular rule."""

import importlib
import pkgutil
import re
import traceback
from collections.abc import Sequence
from dataclasses import replace

from cfn_review import rules as rules_package
from cfn_review.coverage import is_known
from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Crash,
    Finding,
    NotLookedAt,
    Problem,
    Review,
    Rule,
    Unchecked,
    Unknown,
)
from cfn_review.settings import SETTINGS, rule_of

ONE_TEMPLATE = re.compile(r"\bin (this|the) template\b")


def find_rules() -> list[Rule]:
    names = sorted(module.name for module in pkgutil.iter_modules(rules_package.__path__))
    rules = [_load(name) for name in names] + [rule_of(setting) for setting in SETTINGS]
    if len({rule.id for rule in rules}) < len(rules):
        raise ValueError("two rules have the same id")
    return sorted(rules, key=lambda rule: rule.id)


def rules_for(profile: str) -> list[Rule]:
    return [rule for rule in find_rules() if rule.only_for in ("", profile)]


def _load(name: str) -> Rule:
    rule: Rule = importlib.import_module(f"{rules_package.__name__}.{name}").RULE
    if rule.id != name.upper().replace("_", "-"):
        raise ValueError(f"rules/{name}.py defines {rule.id}: the file name and the id must match")
    return rule


def review(
    template: str, architecture: Architecture, rules: Sequence[Rule], go_on: bool = False
) -> Review:
    """`go_on`: a rule that crashes is noted, and the others still report. That is for people who
    use the tool. Tests and development tools leave it out, so that no crash stays unseen."""
    findings: list[Finding] = []
    unchecked: list[Unchecked] = []
    crashes: list[Crash] = []
    for rule in rules:
        try:
            for result in rule.check(architecture):
                outcome = _outcome(rule, result)
                if isinstance(outcome, Finding):
                    findings.append(outcome)
                else:
                    unchecked.append(outcome)
        except Exception as error:
            if not go_on:
                raise
            crashes.append(Crash(rule, _what_failed(error)))
    done = Review(
        template=template,
        rules=list(rules),
        findings=sorted(findings, key=Finding.sort_key),
        unchecked=sorted(unchecked, key=Unchecked.sort_key),
        left_out=architecture.left_out,
        generated=architecture.generated,
        scenario=architecture.scenario,
        not_looked_at=_not_looked_at(architecture),
        stacks=architecture.stacks,
        notes=architecture.notes,
        crashes=crashes,
    )
    return _of_all_stacks(done) if architecture.stacks else done


def _what_failed(error: Exception) -> str:
    """Without the message of the error, which may contain a value from the template."""
    last = traceback.extract_tb(error.__traceback__)[-1]
    return f"{type(error).__name__} at {last.filename.rpartition('/')[2]}:{last.lineno}"


def _not_looked_at(architecture: Architecture) -> list[NotLookedAt]:
    """Types without any rule. That includes SAM types that `sam.py` doesn't translate."""
    lines: dict[str, dict[str, int]] = {}
    for resource in architecture.resources.values():
        if not is_known(resource.type):
            lines.setdefault(resource.type, {})[resource.logical_id] = resource.line
    return [NotLookedAt(kind, found) for kind, found in sorted(lines.items())]


def _outcome(rule: Rule, result: Problem | CouldNotCheck) -> Finding | Unchecked:
    resource = result.resource
    place = (resource.logical_id, path_text(result.path), resource.line_of(*result.path))
    if isinstance(result, CouldNotCheck):
        return Unchecked(rule, *place, result.unknown.reason)
    # A problem in a resource that may not be created is not shown to exist.
    if isinstance(resource.exists, Unknown):
        return Unchecked(rule, *place, f"it may not be created: {resource.exists.reason}")
    return Finding(rule, result.severity or rule.severity, *place, result.evidence)


def _of_all_stacks(review: Review) -> Review:
    """The rules say \"in this template\", but they looked at all of them."""
    findings = [
        replace(
            finding,
            evidence=tuple(
                replace(step, text=ONE_TEMPLATE.sub("in these stacks", step.text))
                for step in finding.evidence
            ),
        )
        for finding in review.findings
    ]
    return replace(review, findings=findings)


def path_text(path: tuple[str | int, ...]) -> str:
    """`("Ingress", 1, "Port")` becomes `Ingress[1].Port`."""
    text = "".join(f"[{step}]" if isinstance(step, int) else f".{step}" for step in path)
    return text.removeprefix(".")
