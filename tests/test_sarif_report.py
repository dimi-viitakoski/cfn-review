"""The SARIF report, checked against the official schema."""

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft4Validator

from cfn_review.cli import main

TESTS = Path(__file__).parent
SCHEMA = json.loads((TESTS / "schemas" / "sarif-schema-2.1.0.json").read_text())
TEMPLATES = sorted((TESTS / "fixtures").glob("*.yaml")) + sorted((TESTS / "rules").glob("*/*.yaml"))


def run(capsys: pytest.CaptureFixture[str], *arguments: str) -> dict[str, Any]:
    main([*arguments, "--format", "sarif"])
    document = json.loads(capsys.readouterr().out)
    assert [error.message for error in Draft4Validator(SCHEMA).iter_errors(document)] == []
    [result] = document["runs"]
    return dict(result)


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_every_report_follows_the_official_schema(
    path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(capsys, str(path))


def test_a_finding_can_be_placed_in_the_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(TESTS)
    report = run(capsys, "fixtures/weak-app.yaml")
    result = next(r for r in report["results"] if r["ruleId"] == "SEC-005")
    place = result["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "fixtures/weak-app.yaml"
    assert place["region"]["startLine"] == 24
    assert result["level"] == "error"
    assert len(result["relatedLocations"]) == 3
    rule = report["tool"]["driver"]["rules"][result["ruleIndex"]]
    assert rule["id"] == "SEC-005"
    assert rule["properties"]["security-severity"] == "8.0"


def test_only_security_rules_count_as_security(capsys: pytest.CaptureFixture[str]) -> None:
    report = run(capsys, str(TESTS / "fixtures" / "weak-app.yaml"))
    for rule in report["tool"]["driver"]["rules"]:
        assert ("security-severity" in rule["properties"]) == rule["id"].startswith("SEC-")


def test_an_accepted_finding_is_suppressed_with_its_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "e.yaml"
    file.write_text(
        "rules:\n"
        "  - {match: SEC-002, action: suppress, reason: a demo}\n"
        "  - {match: SEC-005, action: downgrade, to: low, reason: only inside}\n"
    )
    template = str(TESTS / "fixtures" / "weak-app.yaml")
    results = run(capsys, template, "--exceptions", str(file))["results"]
    accepted = {r["ruleId"]: r["suppressions"] for r in results if "suppressions" in r}
    assert accepted == {
        "SEC-002": [{"kind": "external", "status": "accepted", "justification": "a demo"}]
    }
    [lowered] = [r for r in results if r["ruleId"] == "SEC-005"]
    assert lowered["level"] == "note"
    assert lowered["properties"]["loweredBecause"] == "only inside"


def test_what_could_not_be_checked_is_not_a_result(capsys: pytest.CaptureFixture[str]) -> None:
    report = run(capsys, str(TESTS / "rules" / "REL-006" / "unknown.yaml"))
    assert "REL-006" not in {result["ruleId"] for result in report["results"]}
    notes = report["invocations"][0]["toolExecutionNotifications"]
    assert "REL-006" in {note["associatedRule"]["id"] for note in notes}


def test_the_fingerprint_survives_moved_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def fingerprints(text: str) -> list[str]:
        file = tmp_path / "t.yaml"
        file.write_text(text)
        results = run(capsys, str(file))["results"]
        assert all("primaryLocationLineHash" not in r["partialFingerprints"] for r in results)
        return [result["partialFingerprints"]["cfnReviewIdentity/v1"] for result in results]

    text = (TESTS / "fixtures" / "weak-app.yaml").read_text()
    before = fingerprints(text)
    assert before == fingerprints("# a new first line\n" + text)
    assert len(before) == len(set(before)) == 6


def test_template_text_cannot_add_links_and_odd_file_names_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("my file#1.yaml").write_text(
        'Resources: {"[x](http://example.com){0}": {Type: "AWS::EC2::EIP"}}'
    )
    [result] = run(capsys, "my file#1.yaml")["results"]
    assert result["message"]["text"].startswith(r"\[x\](http://example.com){{0}}: ")
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "my%20file%231.yaml"


def test_projects_with_the_same_name_are_kept_apart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("one/infra", "two/infra", "deep/infra/templates"):
        shutil.copytree(TESTS.parent / "examples" / "stacks", name)
    ids = {
        name: run(capsys, name)["automationDetails"]["id"]
        for name in ("one/infra", "two/infra", "deep/infra", ".")
    }
    assert ids["one/infra"] == "cfn-review/one/infra/"
    assert ids["two/infra"] == "cfn-review/two/infra/"
    assert ids["deep/infra"] == "cfn-review/deep/infra/templates/infra/"
    assert len(set(ids.values())) == 4


def test_a_secret_is_not_in_the_report(capsys: pytest.CaptureFixture[str]) -> None:
    report = run(capsys, str(TESTS / "fixtures" / "weak-storage.yaml"))
    assert "SEC-003" in {result["ruleId"] for result in report["results"]}
    assert "example-password" not in json.dumps(report)


def test_a_file_name_that_is_not_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    file = os.fsdecode(os.fsencode(tmp_path) + b"/t\xff.yaml")
    shutil.copy(TESTS / "fixtures" / "weak-template.yaml", file)
    monkeypatch.chdir(tmp_path)
    main([os.path.basename(file), "--format", "sarif"])
    assert "t%FF.yaml" in capsys.readouterr().out
