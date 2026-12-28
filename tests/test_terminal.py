"""What a person sees in the terminal: colour, width and places that an editor can open."""

import re
from pathlib import Path

import pytest

from cfn_review.cli import main

OPEN = """
  Group{n}:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress: [{{CidrIp: 0.0.0.0/0, IpProtocol: tcp, FromPort: 3306, ToPort: 3306}}]
"""


@pytest.fixture(autouse=True)
def nothing_known(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("NO_COLOR", "FORCE_COLOR", "COLUMNS", "CFN_REVIEW_FOLDER", "CFN_REVIEW_COMMAND"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


def summary(capsys: pytest.CaptureFixture[str], count: int = 1) -> str:
    Path("a.yaml").write_text("Resources:" + "".join(OPEN.format(n=n) for n in range(count)))
    main(["a.yaml", "--format", "summary"])
    return capsys.readouterr().out


def plain(text: str) -> str:
    return re.sub(r"\x1b\[[\d;]+m", "", text)


def test_colour_changes_nothing_else(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    without = summary(capsys)
    assert "\x1b" not in without
    monkeypatch.setenv("FORCE_COLOR", "1")
    coloured = summary(capsys)
    assert "\x1b" in coloured
    assert plain(coloured) == without
    monkeypatch.setenv("NO_COLOR", "1")
    assert summary(capsys) == without


@pytest.mark.parametrize("form", ["markdown", "html", "json", "sarif"])
def test_reports_have_no_colour(
    form: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    Path("a.yaml").write_text("Resources:" + OPEN.format(n=1))
    main(["a.yaml", "--format", form])
    assert "\x1b" not in capsys.readouterr().out


def test_a_place_starts_where_the_person_is(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CFN_REVIEW_FOLDER", "../my shop")
    assert re.search(r"(?:critical|high)  +\.\./my shop/a\.yaml:\d+  Database", summary(capsys))
    monkeypatch.setenv("CFN_REVIEW_FOLDER", "a\x1b[2J")
    assert "\x1b" not in summary(capsys)


@pytest.mark.parametrize("columns", [40, 60, 80, 120])
def test_a_narrow_window(
    columns: int, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", str(columns))
    text = summary(capsys)
    assert "Database or file port open to the internet" in text
    places = [line for line in text.splitlines() if "a.yaml:" in line]
    assert len(places) == 1
    assert len(places[0]) <= columns
    lines = [line for line in text.splitlines() if line.startswith("── ")]
    assert [line.strip("─ ") for line in lines] == ["Result", "Fix these first", "Next"]
    main(["--explain", "SEC-003"])
    explained = capsys.readouterr().out
    fix = explained.split("── Fix ")[1].split("\n\n")[0]
    lines += [line for line in explained.splitlines() if line.startswith("── ")]
    assert {len(line) for line in lines} == {min(columns - 1, 100)}
    assert max(map(len, fix.splitlines())) <= columns


def test_columns_are_straight(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "120")
    lines = summary(capsys, 3).splitlines()
    levels = [line for line in lines if re.match(r"[×▲◆●i] [A-Z][a-z]+ .*\d   ", line)]  # noqa: RUF001
    assert len(levels) == 5
    assert len({re.search(r"\d", line).start() for line in levels}) == 1  # type: ignore[union-attr]
    places = [line for line in lines if "a.yaml:" in line]
    assert {line.index("a.yaml:") for line in places} == {12}
    assert not [line for line in lines if line.startswith(" ")]


def test_a_file_gets_no_lines(capsys: pytest.CaptureFixture[str]) -> None:
    text = summary(capsys)
    main(["--explain", "SEC-003"])
    text += capsys.readouterr().out
    assert "──" not in text
    assert "Result\n" not in text
    assert "\n\nFix\n" in text


def test_many_places_are_counted(capsys: pytest.CaptureFixture[str]) -> None:
    text = summary(capsys, 5)
    assert text.count("a.yaml:") == 3
    assert "and 2 more in the full report" in text


@pytest.mark.parametrize("columns", ["", "0", "-1", "wide", "99999"])
def test_a_width_that_makes_no_sense(
    columns: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    known = summary(capsys)
    monkeypatch.setenv("COLUMNS", columns)
    assert summary(capsys) == known
