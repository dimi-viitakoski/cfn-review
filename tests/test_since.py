"""What changed since the last review. A finding that is only hidden must not count as fixed."""

import json
from pathlib import Path
from typing import Any

import pytest

from cfn_review.cli import main

RULE = "{{CidrIp: 0.0.0.0/0, IpProtocol: tcp, FromPort: {0}, ToPort: {0}}}"
MYSQL, HTTPS = RULE.format(3306), RULE.format(443)


def group(*rules: str, name: str = "Group", more: str = "") -> str:
    return (
        f"  {name}:\n    Type: AWS::EC2::SecurityGroup\n{more}"
        f"    Properties: {{SecurityGroupIngress: [{', '.join(rules)}]}}\n"
    )


ADDRESS = "  Address: {Type: 'AWS::EC2::EIP'}\n"
OPEN = "Resources:\n" + group(MYSQL)


@pytest.fixture(autouse=True)
def own_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)


def since(
    capsys: pytest.CaptureFixture[str],
    before: str,
    after: str,
    then: tuple[str, ...] = (),
    now: tuple[str, ...] = (),
) -> Any:
    Path("a.yaml").write_text(before)
    main(["a.yaml", "--format", "json", *then])
    Path("last.json").write_text(capsys.readouterr().out)
    Path("a.yaml").write_text(after)
    main(["a.yaml", "--format", "json", "--since", "last.json", *now])
    return json.loads(capsys.readouterr().out)["since"]


def nothing(**but: Any) -> dict[str, Any]:
    empty: dict[str, Any] = {"fixed": [], "new": [], "more_severe": [], "less_severe": []}
    return {**empty, "from_new_rules": 0, "accepted_or_not_checked_now": 0, **but}


def test_no_change(capsys: pytest.CaptureFixture[str]) -> None:
    assert since(capsys, OPEN, OPEN) == nothing()


def test_fixed_and_new(capsys: pytest.CaptureFixture[str]) -> None:
    changed = since(capsys, OPEN, "Resources:\n" + ADDRESS)
    assert changed["fixed"] == [{"rule": "SEC-001", "resource": "Group"}]
    assert changed["new"] == ["COST-004/Address/"]


def test_a_moved_line_or_list_item_is_no_change(capsys: pytest.CaptureFixture[str]) -> None:
    after = "# a comment\n\nResources:\n" + group(HTTPS, HTTPS, MYSQL)
    assert since(capsys, OPEN, after) == nothing()


def test_one_of_two_is_fixed(capsys: pytest.CaptureFixture[str]) -> None:
    both = "Resources:\n" + group(MYSQL, RULE.format(5432))
    assert since(capsys, both, OPEN) == nothing(fixed=[{"rule": "SEC-001", "resource": "Group"}])
    assert len(since(capsys, OPEN, both)["new"]) == 1


def test_the_right_one_of_two_is_new(capsys: pytest.CaptureFixture[str]) -> None:
    after = "Resources:\n" + group(RULE.format(5432), MYSQL)
    assert since(capsys, OPEN, after)["new"] == ["SEC-001/Group/SecurityGroupIngress[0]"]


def test_a_problem_that_got_worse(capsys: pytest.CaptureFixture[str]) -> None:
    used = OPEN + "  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n"
    used += "      Engine: mysql\n"
    used += "      PubliclyAccessible: true\n      VPCSecurityGroups: [!GetAtt Group.GroupId]\n"
    changed = since(capsys, OPEN, used)
    assert len(changed["more_severe"]) == 1
    assert len(since(capsys, used, OPEN)["less_severe"]) == 1
    for form in ("html", "markdown", "summary"):
        main(["a.yaml", "--format", form, "--since", "last.json"])
        assert "less severe" in capsys.readouterr().out


def test_an_accepted_one_does_not_hide_a_new_one(capsys: pytest.CaptureFixture[str]) -> None:
    since(capsys, OPEN, "Resources:\n" + group(MYSQL, RULE.format(5432)))
    last = json.loads(Path("last.json").read_text())
    last["accepted"], last["findings"] = last["findings"], []
    Path("last.json").write_text(json.dumps(last))
    main(["a.yaml", "--format", "summary", "--since", "last.json"])
    assert "Since the last review:  1 new\n" in capsys.readouterr().out


def test_accepted_is_not_fixed(capsys: pytest.CaptureFixture[str]) -> None:
    Path("ok.yaml").write_text("rules: [{match: SEC-001, action: suppress, reason: demo}]")
    accept = ("--exceptions", "ok.yaml")
    assert since(capsys, OPEN, OPEN, now=accept) == nothing(accepted_or_not_checked_now=1)
    assert since(capsys, OPEN, OPEN, then=accept) == nothing()


def test_an_unknown_value_is_not_fixed(capsys: pytest.CaptureFixture[str]) -> None:
    unknown = MYSQL.replace("0.0.0.0/0", "!Ref Net")
    after = "Parameters: {Net: {Type: String}}\nResources:\n" + group(unknown)
    assert since(capsys, OPEN, after) == nothing(accepted_or_not_checked_now=1)


def test_a_resource_that_is_not_built_is_not_fixed(capsys: pytest.CaptureFixture[str]) -> None:
    after = "Conditions: {Never: !Equals [a, b]}\nResources:\n"
    after += group(MYSQL, more="    Condition: Never\n") + "  T: {Type: 'AWS::SNS::Topic'}\n"
    assert since(capsys, OPEN, after) == nothing(accepted_or_not_checked_now=1)


def test_a_loop_may_hide_anything(capsys: pytest.CaptureFixture[str]) -> None:
    loop = "Resources:\n  Fn::ForEach::Loop: [X, [a], {}]\n  T: {Type: 'AWS::SNS::Topic'}\n"
    assert since(capsys, OPEN, loop) == nothing(accepted_or_not_checked_now=1)


@pytest.mark.parametrize(
    ("then", "now"),
    [
        (("--profile", "personal"), ()),
        ((), ("--param", "Env=prod")),
        (("--param", "Env=dev"), ("--param", "Env=prod")),
        ((), ("--scenario", "a:Env=dev", "--scenario", "b:Env=prod")),
    ],
)
def test_other_options_are_not_compared(
    then: tuple[str, ...], now: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    text = "Parameters: {Env: {Type: String, Default: x}}\n"
    text += "Conditions: {Prod: !Equals [!Ref Env, prod]}\n" + OPEN
    text += "  T: {Type: 'AWS::SNS::Topic', Condition: Prod}\n"
    assert "another profile" in since(capsys, text, text, then, now)["problem"]
    assert since(capsys, text, text, now, now) == nothing()


def test_a_new_rule_is_not_a_new_problem(capsys: pytest.CaptureFixture[str]) -> None:
    since(capsys, OPEN, OPEN)
    last = json.loads(Path("last.json").read_text())
    last["rules"] = [rule for rule in last["rules"] if rule["id"] != "SEC-001"]
    last["findings"] = []
    Path("last.json").write_text(json.dumps(last))
    main(["a.yaml", "--format", "summary", "--since", "last.json"])
    assert "Since the last review:  1 from new rules\n" in capsys.readouterr().out


def test_one_template_and_several_are_not_compared(capsys: pytest.CaptureFixture[str]) -> None:
    since(capsys, OPEN, OPEN)
    Path("b.yaml").write_text(OPEN)
    main(["a.yaml", "b.yaml", "--format", "summary", "--since", "last.json"])
    assert "can't be compared, because one of them has" in capsys.readouterr().out


@pytest.mark.parametrize(
    "text",
    ["", "{", "[]", "3", "null", "{}", '{"schema": 1}', "[" * 100_000, "\udcff", '{"schema": 2}'],
)
def test_a_damaged_report_stops_nothing(text: str, capsys: pytest.CaptureFixture[str]) -> None:
    Path("a.yaml").write_text(OPEN)
    Path("last.json").write_bytes(text.encode("utf-8", "surrogateescape"))
    assert main(["a.yaml", "--format", "summary", "--since", "last.json"]) == 1
    assert "its JSON report can't be read" in capsys.readouterr().out


def test_every_wrong_part_is_noticed(capsys: pytest.CaptureFixture[str]) -> None:
    since(capsys, OPEN, OPEN)
    good = json.loads(Path("last.json").read_text())
    for key in ("tool", "profile", "scenario", "findings", "accepted", "rules", "failed_rules"):
        for wrong in (3, [3], {"x": 1}, None):
            Path("last.json").write_text(json.dumps({**good, key: wrong}))
            assert main(["a.yaml", "--format", "summary", "--since", "last.json"]) == 1
            assert "can't be compared" in capsys.readouterr().out, (key, wrong)


def test_a_missing_report_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    Path("a.yaml").write_text(OPEN)
    assert main(["a.yaml", "--since", "none.json"]) == 2
    assert "none.json: can't read the earlier report" in capsys.readouterr().err


@pytest.mark.parametrize("form", ["html", "markdown", "summary"])
def test_people_see_it(form: str, capsys: pytest.CaptureFixture[str]) -> None:
    since(capsys, OPEN, "Resources:\n" + ADDRESS)
    main(["a.yaml", "--format", form, "--since", "last.json"])
    assert "1 fixed, 1 new" in capsys.readouterr().out
    main(["a.yaml", "--format", form])
    assert "Since the last review" not in capsys.readouterr().out


def test_an_old_report_can_not_change_the_page(capsys: pytest.CaptureFixture[str]) -> None:
    since(capsys, OPEN, "Resources:\n" + ADDRESS)
    last = json.loads(Path("last.json").read_text())
    last["findings"][0]["resource"] = "<script>\x1b[2J"
    Path("last.json").write_text(json.dumps(last))
    for form in ("html", "markdown", "summary"):
        main(["a.yaml", "--format", form, "--since", "last.json"])
        text = capsys.readouterr().out
        assert "1 fixed" in text
        assert "\x1b" not in text
        assert form == "markdown" or "<script" not in text


@pytest.mark.parametrize(
    ("name", "said"), [("Port", "it used another profile, scenario or parameter"), ("Key", None)]
)
def test_another_value_is_another_question(
    name: str, said: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    """`Port` decides no condition, and still the finding isn't fixed. `Key` may be a secret."""
    text = f"Parameters: {{{name}: {{Type: String, Default: x}}}}\n" + OPEN
    changed = since(capsys, text, text, ("--param", f"{name}=1"), ("--param", f"{name}=2"))
    assert changed.get("problem") == said
    assert (
        since(capsys, text, text, ("--param", f"{name}=1"), ("--param", f"{name}=1")) == nothing()
    )


def test_another_template_is_not_compared(capsys: pytest.CaptureFixture[str]) -> None:
    Path("b.yaml").write_text(OPEN)
    main(["b.yaml", "--format", "json"])
    Path("last.json").write_text(capsys.readouterr().out)
    Path("a.yaml").write_text("Resources:\n" + ADDRESS)
    main(["a.yaml", "--format", "json", "--since", "last.json"])
    changed = json.loads(capsys.readouterr().out)["since"]
    assert changed == {"problem": "it was about another template"}
