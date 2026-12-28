import json
import re
from pathlib import Path
from typing import Any

import pytest

from cfn_review.cli import main

WEAK = Path(__file__).parent / "fixtures" / "weak-template.yaml"

ODD = """
Parameters:
  Env: {Type: String, Default: dev}
  DbPassword: {Type: String, Default: hunter2}
Conditions:
  IsProd: !Equals [!Ref Env, prod]
  Odd: !Equals [!Ref DbPassword, x]
Resources:
  "Sg\\e[2J":
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress: !ImportValue rules
  Topic: {Type: 'AWS::SNS::Topic', Condition: IsProd}
  Fn::ForEach::Loop: [X, [a], {}]
"""


def report(capsys: pytest.CaptureFixture[str], *arguments: str) -> dict[str, Any]:
    main([*arguments, "--format", "json"])
    result: dict[str, Any] = json.loads(capsys.readouterr().out)
    return result


def test_the_weak_template_as_json(capsys: pytest.CaptureFixture[str]) -> None:
    result = report(capsys, str(WEAK))
    assert result["schema"] == 1
    assert (result["verdict"], result["profile"]) == ("Not ready", "production")
    assert result["counts"] == {"critical": 2, "high": 0, "medium": 1, "low": 1, "info": 0}
    assert result["findings"] == [
        {
            "id": "SEC-003/DbPassword/Default",
            "rule": "SEC-003",
            "severity": "critical",
            "resource": "DbPassword",
            "path": "Default",
            "line": 6,
            "evidence": [
                {
                    "line": 6,
                    "text": "the default of parameter DbPassword is a secret in plain text",
                }
            ],
            "decision": None,
        },
        {
            "id": "SEC-001/WebSg/SecurityGroupIngress[1]",
            "rule": "SEC-001",
            "severity": "critical",
            "resource": "WebSg",
            "path": "SecurityGroupIngress[1]",
            "line": 22,
            "evidence": [
                {"line": 22, "text": "port 3306 accepts traffic from 0.0.0.0/0"},
                {"line": 61, "text": "Db uses this security group"},
                {"line": 60, "text": "Db is publicly accessible"},
            ],
            "decision": None,
        },
        {
            "id": "OPS-001/Db/",
            "rule": "OPS-001",
            "severity": "medium",
            "resource": "Db",
            "path": "",
            "line": 52,
            "evidence": [
                {"line": 52, "text": "no alarm in this template would report a problem with Db"}
            ],
            "decision": None,
        },
        {
            "id": "OPS-004/Typo/ImageId",
            "rule": "OPS-004",
            "severity": "low",
            "resource": "Typo",
            "path": "ImageId",
            "line": 65,
            "evidence": [
                {"line": 65, "text": "Typo always starts from the same image, written here"}
            ],
            "decision": None,
        },
    ]
    assert "SEC-001" in {rule["id"] for rule in result["rules"]}


def test_accepted_findings_are_kept_apart(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "e.yaml"
    file.write_text(
        "rules:\n"
        "  - {match: SEC-*, action: suppress, reason: a demo}\n"
        "  - {match: OPS-*, action: suppress, reason: done elsewhere}\n"
    )
    result = report(capsys, str(WEAK), "--exceptions", str(file))
    assert (result["verdict"], result["findings"]) == ("Ready", [])
    assert [accepted["decision"] for accepted in result["accepted"]] == [
        {"source": "exception", "reason": "a demo", "was": "critical"},
        {"source": "exception", "reason": "a demo", "was": "critical"},
        {"source": "exception", "reason": "done elsewhere", "was": "medium"},
        {"source": "exception", "reason": "done elsewhere", "was": "low"},
    ]


def test_gaps_are_reported_without_secrets_or_terminal_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    template = tmp_path / "t.yaml"
    template.write_text(ODD)
    main([str(template), "--format", "json"])
    text = capsys.readouterr().out
    assert "\x1b" not in text
    assert "hunter2" not in text
    result = json.loads(text)
    assert [(m["rule"], m["line"]) for m in result["could_not_check"]] == [
        ("SEC-001", 12),
        ("SEC-002", 12),
        (None, 14),
    ]
    assert result["not_in_scenario"] == [{"resource": "Topic", "line": 13, "condition": "IsProd"}]
    assert result["scenario"]["conditions_depend_on"] == {"DbPassword": "(hidden)", "Env": "dev"}


@pytest.mark.parametrize(
    ("lowered_to", "fail_on", "code"),
    [
        (None, None, 1),
        ("high", None, 1),
        ("medium", None, 0),
        ("medium", "medium", 1),
        ("high", "critical", 0),
        ("info", "info", 1),
    ],
)
def test_exit_codes(tmp_path: Path, lowered_to: str | None, fail_on: str | None, code: int) -> None:
    file = tmp_path / "e.yaml"
    entry = f"{{match: SEC-*, action: downgrade, to: {lowered_to}, reason: r}}"
    file.write_text(f"rules: [{entry if lowered_to else ''}]")
    arguments = [str(WEAK), "--exceptions", str(file)]
    if fail_on:
        arguments += ["--fail-on", fail_on]
    assert main(arguments) == code


def test_an_error_keeps_the_output_empty(capsys: pytest.CaptureFixture[str]) -> None:
    """So a program never mistakes a failed run for a report."""
    assert main(["missing.yaml", "--format", "json"]) == 2
    assert capsys.readouterr().out == ""


def test_every_field_is_in_the_documents() -> None:
    root = Path(__file__).parent.parent
    code = (root / "cfn_review" / "report" / "json.py").read_text(encoding="utf-8")
    page = (root / "docs" / "json-report.md").read_text(encoding="utf-8")
    fields = set(re.findall(r'"([a-z_]+)":', code))
    assert len(fields) > 40
    assert {field for field in fields if f"`{field}`" not in page} == set()
