"""Templates that try to break the tool, hang it or lie in its report, and rules that crash."""

import json
import re
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from cfn_review import cli, template
from cfn_review.engine import find_rules
from cfn_review.limits import TooSlow, time_limit
from cfn_review.model import Architecture, Problem
from cfn_review.report import html, markdown, sarif, summary
from cfn_review.report import json as json_report
from cfn_review.wildcard import in_order

ROOT = Path(__file__).parent.parent
TOPIC = "Resources: {T: {Type: 'AWS::SNS::Topic'}}\n"
ROLE = """\
Resources:
  R:
    Type: AWS::IAM::Role
    Properties: {Policies: [{PolicyDocument: {Statement: [{Effect: Allow, Action: '*'}]}}]}
"""
FUNCTION = "  F%s: {Type: 'AWS::Lambda::Function', Properties: {Role: !GetAtt R.Arn}}\n"
HOSTILE = {
    "deep list": "Resources: " + "[" * 200_000,
    "deep maps": "Resources: " + "{a: " * 100_000,
    "deep JSON": '{"Resources": ' + "[" * 200_000,
    "only tabs": "Resources:\n" + "\t" * 500_000,
    "aliases": "a: &a [x, x]\nb: &b [*a, *a]\nResources: *b",
    "Python object": "Resources: !!python/object/apply:os.system ['id']",
    "zero byte": "Resources: {A\0: 1}",
    "conditions that double": "Conditions:\n"
    + "".join(f"  C{i}: !Or [!Condition C{i + 1}, !Condition C{i + 1}]\n" for i in range(90))
    + "  C90: !Equals [a, b]\nResources: {T: {Type: 'AWS::SNS::Topic', Condition: C0}}\n",
    "text that doubles": "Resources: {T: {Type: 'AWS::SNS::Topic', Properties: {TopicName: !Sub ["
    + f"'{'${X}' * 2000}', {{X: !Sub ['{'${Y}' * 2000}', {{Y: {'z' * 2000}}}]}}]}}}}}}\n",
    "many functions": ROLE + "".join(FUNCTION % number for number in range(2000)),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_template_ends_soon(
    name: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "a.yaml").write_text(HOSTILE[name])
    start = time.monotonic()
    assert cli.main([str(tmp_path / "a.yaml"), "--time-limit", "20"]) in (0, 1, 2)
    assert time.monotonic() - start < 15
    assert "stopped after" not in capsys.readouterr().err


# --- comparing with gaps ------------------------------------------------------------------


def test_many_wildcards_are_quick() -> None:
    with time_limit(10):
        assert not in_order(["sqs:", *"a" * 60, "!"], "sqs:" + "a" * 5000)
        assert in_order(["sqs:", *"a" * 60, ""], "sqs:" + "a" * 5000)


@pytest.mark.parametrize(
    "pattern", ["a*b", "*", "a", "*a*b*", "a**b", "", "*ab", "ab*", "a?b*b", "?"]
)
def test_the_quick_way_gives_the_same_answer(pattern: str) -> None:
    """The plain expression is right too, only slow."""
    plain = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    texts = ["", "a", "b", "ab", "aab", "abb", "abab", "ba", "aXb", "AB", "a\nb", "aabbab", "?"]
    for text in texts:
        wanted = re.fullmatch(plain, text, re.IGNORECASE | re.DOTALL) is not None
        assert in_order(pattern.split("*"), text, any_case=True, joker="?") is wanted, text


# --- reading ------------------------------------------------------------------------------


def test_both_readers_agree(monkeypatch: pytest.MonkeyPatch) -> None:
    assert len(template.READERS) == 2, "the quick reader is missing in the image"
    files = [p for folder in ("tests", "examples") for p in (ROOT / folder).rglob("*.yaml")]
    texts = [path.read_text(encoding="utf-8") for path in files]
    quick = [_read(text) for text in texts]
    monkeypatch.setattr(template, "READERS", template.READERS[-1:])
    assert quick == [_read(text) for text in texts]


def _read(text: str) -> str:
    try:
        return repr(template.parse(text))
    except template.TemplateError as error:
        return str(error)


# --- time ---------------------------------------------------------------------------------


def test_a_review_that_takes_too_long_stops(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def forever(_: object) -> None:
        while True:
            pass

    (tmp_path / "a.yaml").write_text(TOPIC)
    monkeypatch.setattr(cli, "load", forever)
    assert cli.main([str(tmp_path / "a.yaml"), "--time-limit", "1"]) == 2
    assert "stopped after 1 seconds" in capsys.readouterr().err


def test_the_limit_is_gone_afterwards() -> None:
    with pytest.raises(TooSlow), time_limit(1):
        time.sleep(5)
    time.sleep(1.1)
    with pytest.raises(SystemExit):
        cli.main(["a.yaml", "--time-limit", "-1"])


# --- a rule that crashes ------------------------------------------------------------------


@pytest.fixture
def broken_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    def crash(architecture: Architecture) -> Iterator[Problem]:
        raise KeyError("Kesa2024!")  # a value from the template must not reach the report
        yield

    rules = [replace(r, check=crash) if r.id == "OPS-001" else r for r in find_rules()]
    monkeypatch.setattr(cli, "rules_for", lambda _: rules)


@pytest.mark.usefixtures("broken_rule")
@pytest.mark.parametrize("form", ["markdown", "html", "summary", "json", "sarif"])
def test_the_others_still_report(form: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([str(ROOT / "examples" / "shop"), "--format", form]) == 1
    shown = capsys.readouterr().out.replace("\\", "")
    assert "SEC-006" in shown
    assert "KeyError at test_hostile.py:" in shown
    assert "Kesa2024" not in shown


@pytest.mark.usefixtures("broken_rule")
def test_a_failed_rule_is_never_ready(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.yaml").write_text(TOPIC)
    path = str(tmp_path / "a.yaml")
    assert cli.main([path, "--format", "json"]) == 1
    document = json.loads(capsys.readouterr().out)
    assert document["verdict"] == "Not fully checked"
    assert document["failed_rules"][0]["rule"] == "OPS-001"
    cli.main([path, "--format", "sarif"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    scenarios = ["--scenario", "a", "--scenario", "b"]
    assert cli.main([path, "--format", "summary", *scenarios]) in (1, 2)


def test_every_report_knows_the_verdict() -> None:
    assert all(hasattr(r, "render") for r in (html, json_report, markdown, sarif, summary))
    assert set(html.VERDICTS) == set(type(next(iter(html.VERDICTS))))


def test_a_crash_of_the_tool_shows_no_values(tmp_path: Path) -> None:
    code = (
        "import runpy, cfn_review.cli as c\n"
        "def main(): raise ValueError('Kesa2024!')\n"
        "c.main = main\nrunpy.run_module('cfn_review', run_name='__main__')"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, cwd=tmp_path
    )
    assert done.returncode == 2
    assert "cfn-review itself failed (ValueError at " in done.stderr
    assert "Kesa2024" not in done.stderr
    assert "Traceback" not in done.stderr


# --- found by tools/fuzz.py ---------------------------------------------------------------


def test_a_sub_with_a_wrong_second_part(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    text = "Resources: {T: {Type: 'AWS::SNS::Topic', Properties: {TopicName: !Sub ['${A}', 5]}}}\n"
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text(text)
    assert cli.main([str(tmp_path)]) == 0
    assert "Review of" in capsys.readouterr().out


def test_an_output_that_is_only_a_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    parent = (
        "Resources: {N: {Type: 'AWS::CloudFormation::Stack', "
        "Properties: {TemplateURL: 'x/b.yaml'}},"
        " T: {Type: 'AWS::SNS::Topic', Properties: {TopicName: !GetAtt N.Outputs.Id}}}\n"
    )
    (tmp_path / "a.yaml").write_text(parent)
    (tmp_path / "b.yaml").write_text(TOPIC + "Outputs: {Id: text}\n")
    assert cli.main([str(tmp_path), "--format", "json"]) in (0, 1)
    assert json.loads(capsys.readouterr().out)["failed_rules"] == []


@pytest.mark.parametrize("block", ["!Ref T", "!Sub text", "!Split [',', 'a,b']", "!GetAZs ''"])
def test_properties_that_are_one_function(
    block: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rule = f"R: {{Type: 'AWS::EC2::SecurityGroupIngress', Properties: {block}}}"
    text = TOPIC.replace("}}", "}, " + rule + "}")
    (tmp_path / "a.yaml").write_text(text)
    assert cli.main([str(tmp_path / "a.yaml"), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["failed_rules"] == []
    assert "not readable" in str(report["could_not_check"])


@pytest.mark.parametrize("form", ["summary", "markdown"])
def test_a_name_is_no_command_for_github(
    form: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "::error::Fake.yaml").write_text(
        "Resources: {'::error::Fake': {Type: 'AWS::EC2::SecurityGroup', Properties: "
        "{SecurityGroupIngress: [{CidrIp: 0.0.0.0/0, IpProtocol: tcp, FromPort: 3306, "
        "ToPort: 3306}]}}}\n"
    )
    assert cli.main(["::error::Fake.yaml", "--format", form]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert any("error" in line and "Fake" in line for line in lines)
    assert not any(line.strip().startswith("::") for line in lines)


@pytest.mark.parametrize("seconds", ["-1", "4294967296"])
def test_a_time_limit_that_makes_no_sense(seconds: str) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(["a.yaml", "--time-limit", seconds])
    assert stopped.value.code == 2


def test_a_byte_order_mark_in_the_middle_is_read_like_the_careful_reader_does() -> None:
    text = "a: 1\n\ufeffb: 2\n"
    assert list(template.read_yaml(text)) == ["a", "\ufeffb"]
