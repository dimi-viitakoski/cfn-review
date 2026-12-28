import json
from dataclasses import replace
from pathlib import Path

import pytest

from cfn_review import policy
from cfn_review.cli import main
from cfn_review.model import (
    Evidence,
    Finding,
    Pillar,
    Review,
    Rule,
    ScenarioNote,
    Severity,
)
from cfn_review.policy import Adjustment, Verdict, apply_policy, load_exceptions, verdict
from cfn_review.report.markdown import render
from cfn_review.template import TemplateError

RULE = Rule(
    id="SEC-900",
    title="Title",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="Why.",
    fix="Fix.",
    example="A: 1",
    docs="https://x",
    check=lambda _: [],
)


def finding(resource: str, severity: Severity = Severity.HIGH, rule: Rule = RULE) -> Finding:
    return Finding(rule, severity, resource, "", 1, (Evidence("because", 1),))


def review_of(*findings: Finding) -> Review:
    return Review("t.yaml", [RULE], list(findings), [], [], {}, ScenarioNote([], {}))


def exceptions(tmp_path: Path, text: str) -> list[Adjustment]:
    path = tmp_path / "exceptions.yaml"
    path.write_text(text)
    return load_exceptions(path)


def test_an_accepted_finding_stays_visible_and_stops_counting() -> None:
    accept = Adjustment("SEC-900", "a *public* site", resource="A")
    result = apply_policy(review_of(finding("A"), finding("B")), [accept], "production")
    assert [f.resource for f in result.findings] == ["B"]
    assert [f.resource for f in result.accepted] == ["A"]
    alone = apply_policy(review_of(finding("A")), [accept], "production")
    assert verdict(alone) is Verdict.READY
    text = render(alone)
    assert "nothing open · 1 accepted" in text
    assert "- **SEC-900** Title on A, line 1 (high): a \\*public\\* site" in text


def test_a_lowered_finding_says_why() -> None:
    lower = Adjustment("SEC-*", "only a test", to=Severity.LOW)
    result = apply_policy(review_of(finding("A")), [lower], "production")
    assert result.findings[0].severity is Severity.LOW
    assert "- Lowered from high (exception): only a test" in render(result)


def test_an_adjustment_never_raises_a_severity() -> None:
    lower = Adjustment("*", "reason", to=Severity.HIGH)
    result = apply_policy(review_of(finding("A", Severity.LOW)), [lower], "production")
    assert result.findings == [finding("A", Severity.LOW)]


def test_exceptions_come_before_the_profile_and_the_first_match_wins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(policy.PROFILES, "personal", (Adjustment("SEC-900", "p"),))
    first = Adjustment("SEC-900", "first", resource="A", to=Severity.MEDIUM)
    second = Adjustment("SEC-900", "second", resource="A", to=Severity.INFO)
    result = apply_policy(review_of(finding("A"), finding("B")), [first, second], "personal")
    assert [(f.resource, f.severity) for f in result.findings] == [("A", Severity.MEDIUM)]
    [accepted] = result.accepted
    assert accepted.decision is not None
    assert (accepted.resource, accepted.decision.source) == ("B", "profile personal")
    assert "Profile: personal" in render(result)


def test_a_pattern_covers_only_the_rules_it_names() -> None:
    other = replace(RULE, id="REL-900")
    result = apply_policy(
        review_of(finding("A"), finding("A", rule=other)), [Adjustment("SEC-*", "r")], "production"
    )
    assert [f.rule.id for f in result.findings] == ["REL-900"]


def test_production_relaxes_nothing() -> None:
    assert policy.PROFILES["production"] == ()


def test_reading_exceptions(tmp_path: Path) -> None:
    text = """
rules:
  - {match: SEC-001, resource: Db, action: suppress, reason: known}
  - match: "REL-*"
    action: downgrade
    to: low
    reason: a test stack
"""
    assert exceptions(tmp_path, text) == [
        Adjustment("SEC-001", "known", "Db"),
        Adjustment("REL-*", "a test stack", None, Severity.LOW),
    ]
    assert exceptions(tmp_path, "rules:\n") == []


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ("{match: X, action: suppress}", "line 2: an exception needs 'reason'"),
        ("{match: X, action: suppress, reason: ' '}", "needs 'reason'"),
        ("{action: suppress, reason: r}", "needs 'match'"),
        ("{match: X, reason: r}", "needs 'action'"),
        ("{match: X, action: ignore, reason: r}", "must be 'suppress' or 'downgrade'"),
        ("{match: X, action: downgrade, reason: r}", "needs 'to'"),
        ("{match: X, action: downgrade, to: tiny, reason: r}", "'to' must be one of: critical"),
        ("{match: X, action: suppress, to: low, reason: r}", "only goes with"),
        ("{match: X, action: suppress, reason: r, resouce: A}", "unknown key 'resouce'"),
        ("{match: X, action: suppress, reason: r, resource: }", "needs 'resource'"),
        ("text", "must have named values"),
    ],
)
def test_a_wrong_exception_is_an_error(tmp_path: Path, entry: str, message: str) -> None:
    with pytest.raises(TemplateError, match=message):
        exceptions(tmp_path, f"rules:\n  - {entry}\n")


def test_a_wrong_exceptions_file_is_an_error(tmp_path: Path) -> None:
    for text in ("", "- a", "rule: []", "rules: {}", "rules: []\nmore: 1"):
        with pytest.raises(TemplateError):
            exceptions(tmp_path, text)


def test_one_nat_gateway_is_acceptable_in_a_personal_project(
    capsys: pytest.CaptureFixture[str],
) -> None:
    template = str(Path(__file__).parent / "fixtures" / "weak-network.yaml")
    main([template, "--profile", "personal"])
    text = capsys.readouterr().out
    assert "Lowered from medium (profile personal): one NAT gateway is a reasonable" in text


def test_a_lab_keeps_security_and_the_budget_in_view(capsys: pytest.CaptureFixture[str]) -> None:
    def severities(profile: str) -> dict[str, str]:
        found = {}
        for name in ("weak-app", "weak-network", "weak-events", "weak-storage", "weak-server"):
            template = str(Path(__file__).parent / "fixtures" / f"{name}.yaml")
            main([template, "--profile", profile, "--format", "json"])
            findings = json.loads(capsys.readouterr().out)["findings"]
            found.update({f["rule"]: f["severity"] for f in findings})
        return found

    normal, lab = severities("production"), severities("learner-lab")
    changed = {rule for rule in normal if normal[rule] != lab[rule]}
    assert {rule for rule in lab if not rule.startswith("LAB-")} == normal.keys()
    assert {rule for rule in changed if rule.startswith("SEC-")} == {"SEC-005"}
    assert changed & {"COST-001", "COST-004", "PERF-001"} == set()
    assert (lab["SEC-005"], lab["OPS-001"]) == ("medium", "info")
