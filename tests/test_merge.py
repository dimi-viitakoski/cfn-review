"""Several scenarios in one review."""

import json
from pathlib import Path
from typing import Any

import pytest

from cfn_review.cli import main

TEMPLATE = """
Parameters:
  Env: {Type: String, Default: dev, AllowedValues: [dev, prod]}
  Office: {Type: String, Default: 10.0.0.0/8}
  DbPassword: {Type: String, NoEcho: true}
Conditions:
  IsProd: !Equals [!Ref Env, prod]
  IsDev: !Equals [!Ref Env, dev]
Resources:
  Group:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - {IpProtocol: "-1", CidrIp: !Ref Office}
  Server:
    Type: AWS::EC2::Instance
    Condition: IsProd
    Properties: {ImageId: ami-0123456789abcdef0, SecurityGroupIds: [!Ref Group]}
  Tool:
    Type: AWS::EC2::Instance
    Condition: IsDev
    Properties: {ImageId: ami-0123456789abcdef0}
  Always: {Type: "AWS::EC2::EIP"}
  App: {Type: "AWS::Serverless::Application", Condition: IsDev}
  Job: {Type: "AWS::Serverless::StateMachine"}
"""
OPEN = ["--param", "Office=0.0.0.0/0"]
BOTH = ["--scenario", "dev", "--scenario", "prod:Env=prod"]


@pytest.fixture
def template(tmp_path: Path) -> str:
    file = tmp_path / "t.yaml"
    file.write_text(TEMPLATE)
    return str(file)


def run(capsys: pytest.CaptureFixture[str], *arguments: str) -> str:
    assert main(list(arguments)) in (0, 1), capsys.readouterr().err
    return capsys.readouterr().out


def as_json(capsys: pytest.CaptureFixture[str], *arguments: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(run(capsys, *arguments, "--format", "json"))
    return result


def test_the_same_problem_is_one_finding(template: str, capsys: pytest.CaptureFixture[str]) -> None:
    result = as_json(capsys, template, *OPEN, *BOTH)
    found = {
        f["id"]: (f["severity"], f["scenarios"], f.get("worst_in")) for f in result["findings"]
    }
    # In prod a server uses the group, so there it's worse.
    group = "SEC-002/Group/SecurityGroupIngress[0]"
    assert found[group] == ("critical", ["dev", "prod"], "prod")
    assert found["COST-004/Always/"] == ("low", ["dev", "prod"], None)
    assert found["OPS-004/Server/ImageId"] == ("low", ["prod"], None)
    assert found["OPS-004/Tool/ImageId"] == ("low", ["dev"], None)
    assert result["verdict"] == "Not ready"


def test_nothing_is_lost_or_added(template: str, capsys: pytest.CaptureFixture[str]) -> None:
    def ids(*arguments: str) -> set[str]:
        return {f["id"] for f in as_json(capsys, template, *OPEN, *arguments)["findings"]}

    assert ids(*BOTH) == ids() | ids("--param", "Env=prod")
    assert ids("--scenario", "prod:Env=prod") == ids("--param", "Env=prod")


def test_programs_see_every_scenario(template: str, capsys: pytest.CaptureFixture[str]) -> None:
    result = as_json(capsys, template, *BOTH)
    assert result["scenario"] is None
    assert [(s["name"], s["changed"]) for s in result["scenarios"]] == [
        ("dev", []),
        ("prod", ["Env"]),
    ]
    assert [(r["resource"], r["scenarios"]) for r in result["not_in_scenario"]] == [
        ("Server", ["dev"]),
        ("Tool", ["prod"]),
        ("App", ["prod"]),
    ]
    missed = [(n["type"].split("::")[-1], n["count"]) for n in result["not_looked_at"]]
    assert missed == [("Application", 1), ("StateMachine", 1)]
    sarif = json.loads(run(capsys, template, *BOTH, "--format", "sarif"))
    texts = [r["message"]["text"] for r in sarif["runs"][0]["results"]]
    assert [t.endswith("; only in prod)") for t in texts if t.startswith("Server: Fixed")] == [True]
    assert not any("only in" in t for t in texts if t.startswith("Always"))


def test_a_plain_run_says_nothing_about_scenarios(
    template: str, capsys: pytest.CaptureFixture[str]
) -> None:
    result = as_json(capsys, template)
    assert result["scenarios"] == []
    assert "scenarios" not in json.dumps(result["findings"])
    assert "only in" not in run(capsys, template)


def test_the_report_for_people(template: str, capsys: pytest.CaptureFixture[str]) -> None:
    report = run(capsys, template, *OPEN, *BOTH)
    assert "Scenario dev: default parameters, with Office changed" in report
    assert "Scenario prod: default parameters, with Env, Office changed" in report
    assert "- This is the severity in scenario prod. In another scenario it's lower" in report
    assert "**Server**, line 18, only in prod" in report
    assert "**Always**, line 23\n" in report
    assert "## Not part of every scenario" in report
    assert "condition IsProd is false in dev" in report


def test_exceptions_count_for_the_merged_finding(
    template: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "e.yaml"
    file.write_text("rules: [{match: '*', action: suppress, reason: a demo}]")
    report = run(capsys, template, *OPEN, *BOTH, "--exceptions", str(file))
    assert report.startswith("# Review of t.yaml\n\n**Ready**")
    assert "(low, only in prod): a demo (exception)" in report


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["prod:Env"], "--scenario prod needs the form"),
        (["pr od:Env=prod"], "only letters"),
        (["prod:Env=prod", "prod:Env=dev"], "'Env' is given twice"),
        (["prod:Nope=hunter2"], "scenario 'prod': the template has no parameter 'Nope'"),
        (["dev", "prod:Env=hunter2"], "scenario 'prod': the value for 'Env'"),
    ],
)
def test_a_wrong_scenario_is_an_error_that_hides_the_value(
    template: str, arguments: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    options = [part for argument in arguments for part in ("--scenario", argument)]
    assert main([template, *options]) == 2
    error = capsys.readouterr().err
    assert message in error
    assert "hunter2" not in error


def test_secrets_stay_out_of_every_format(
    template: str, capsys: pytest.CaptureFixture[str]
) -> None:
    for form in ("markdown", "json", "sarif"):
        secret = ["--scenario", "dev:DbPassword=hunter2", "--scenario", "prod:DbPassword=hunter3"]
        assert "hunter" not in run(capsys, template, *secret, "--format", form)
