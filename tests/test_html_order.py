"""The order of the HTML report, and inside a finding: why, where, how to fix it, and the link."""

from pathlib import Path

import pytest

from cfn_review.cli import main

ADDRESS = """
  Ip{n}:
    Type: AWS::EC2::EIP
"""


def page(count: int, folder: Path, capsys: pytest.CaptureFixture[str]) -> str:
    template = folder / "t.yaml"
    template.write_text("Resources:" + "".join(ADDRESS.format(n=n) for n in range(count)))
    main([str(template), "--format", "html"])
    return capsys.readouterr().out


def test_where_comes_before_the_fix_and_the_link_is_last(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = page(1, tmp_path, capsys)
    parts = [
        "Why it matters",
        "<h3>Location",
        "<h3>Fix",
        "<h3>Example",
        "AWS documentation",
    ]
    found = [text.index(part) for part in parts]
    assert found == sorted(found)


@pytest.mark.parametrize(
    ("count", "folded"), [(5, ""), (6, "1 more place<"), (8, "3 more places<")]
)
def test_many_places_are_folded(
    count: int, folded: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = page(count, tmp_path, capsys)
    assert text.count('<div class="place">') == count
    assert folded in text if folded else " more place" not in text


def test_the_result_comes_first_and_the_details_last(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = page(1, tmp_path, capsys)
    parts = ['class="verdict"', 'class="levels"', "Where the findings are", "All findings"]
    found = [text.index(part) for part in parts]
    assert found == sorted(found)
    assert '<a href="#low">' in text
    assert '<h3 class="level" id="low">' in text


def test_a_report_without_findings_has_no_empty_parts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    template = tmp_path / "t.yaml"
    template.write_text("Resources: {T: {Type: 'AWS::SNS::Topic'}}")
    main([str(template), "--format", "html"])
    text = capsys.readouterr().out
    assert "Ready" in text
    assert "By pillar" not in text
    assert "All findings" not in text
