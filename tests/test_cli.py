from pathlib import Path

import pytest

from cfn_review.cli import main

WEAK = str(Path(__file__).parent / "fixtures" / "weak-template.yaml")


def test_help_describes_the_tool(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--help"])
    assert stopped.value.code == 0
    assert "CloudFormation template" in capsys.readouterr().out


def test_missing_template_argument_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as stopped:
        main([])
    assert stopped.value.code == 2


def test_a_template_without_problems_is_ready(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = tmp_path / "good.yaml"
    good.write_text("Resources:\n  Topic: {Type: 'AWS::SNS::Topic'}\n")
    assert main([str(good)]) == 0
    assert "**Ready**, counting only the checks in this tool" in capsys.readouterr().out


def test_a_serious_finding_makes_the_command_fail(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([WEAK]) == 1
    report = capsys.readouterr().out
    assert "SEC-001" in report
    assert "Kesa2024" not in report


def test_an_error_can_not_control_the_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text('Resources: {R: {Type: T, Condition: {"\\e[2J": 1}}}\nA: !<\x21%1B[2J> x\n')
    assert main([str(bad)]) == 2
    assert "\x1b" not in capsys.readouterr().err


def test_a_bad_template_gives_one_clear_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("Resources:\n  Db: {}\n")
    assert main([str(bad)]) == 2
    assert capsys.readouterr().err == f"error: {bad}: line 2: resource 'Db' has no Type\n"


def test_a_wrong_param_is_an_error_that_hides_the_value(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([WEAK, "--param", "Nope=hunter2"]) == 2
    error = capsys.readouterr().err
    assert "no parameter 'Nope'" in error
    assert "hunter2" not in error


def test_exceptions_are_read_from_the_current_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    file = tmp_path / ".cfn-review-exceptions.yaml"
    file.write_text("rules: [{match: SEC-*, action: suppress, reason: a demo}]")
    assert main([WEAK]) == 0
    assert "(critical): a demo (exception)" in capsys.readouterr().out
    file.write_text("rules: [{match: SEC-001, action: suppress}]")
    assert main([WEAK]) == 2
    assert "needs 'reason'" in capsys.readouterr().err


def test_a_named_exceptions_file_must_exist(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([WEAK, "--exceptions", "missing.yaml"]) == 2
    assert "missing.yaml: file not found" in capsys.readouterr().err
