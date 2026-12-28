"""A folder as one project, and what the tool says about it before the review."""

import os
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from cfn_review.cli import main
from cfn_review.model import StackNote
from cfn_review.project import connected

ROOT = Path(__file__).parent.parent
TOPIC = "Resources: {T: {Type: 'AWS::SNS::Topic'}}\n"
OPEN = """\
Resources:
  Group:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: x
      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 3306, ToPort: 3306, CidrIp: 0.0.0.0/0}]
"""
EXPORT = TOPIC + "Outputs: {O: {Value: x, Export: {Name: same}}}"
IMPORT = "Resources: {T: {Type: 'AWS::SNS::Topic', Properties: {TopicName: !ImportValue same}}}"
PARENT = """\
Resources:
  Network: {Type: AWS::CloudFormation::Stack, Properties: {TemplateURL: https://x/nested/net.yaml}}
  Gone: {Type: AWS::CloudFormation::Stack, Properties: {TemplateURL: https://x/gone.yaml}}
"""


def folder(path: Path, **files: str) -> Path:
    for name, text in files.items():
        file = path / name.replace("__", "/").replace("_yaml", ".yaml").replace("_json", ".json")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
    return path


def check(path: Path, capsys: pytest.CaptureFixture[str]) -> str:
    assert main(["--check", str(path)]) == 0
    return capsys.readouterr().out.replace(str(path), "")


def test_the_plan_shows_what_belongs_together(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shop = folder(
        tmp_path / "shop",
        main_yaml=PARENT,
        nested__net_yaml=TOPIC,
        broken_yaml="Resources: {T: [",
        settings_json="{}",
        node_modules__x_yaml=TOPIC,
        _hidden_yaml="Resources: [",
    )
    text = check(shop, capsys)
    assert text.startswith("shop  2 templates, reviewed together\n  /main.yaml\n")
    assert "    /nested/net.yaml  (nested stack Network)" in text
    assert "aren't templates: 1 files" in text
    assert "broken.yaml can't be read, so it is left out: line 1" in text
    assert "main/Gone is a nested stack whose template was not given" in text
    assert "node_modules" not in text


def test_a_review_of_a_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shop = folder(tmp_path / "shop", a_yaml=OPEN, b_yaml=TOPIC)
    assert main([str(shop), "--format", "summary"]) == 1
    out = capsys.readouterr()
    assert "Fix these first" in out.out
    assert "a.yaml:6 " in out.out
    assert "sees no links between them" in out.err
    folder(shop, c_yaml=EXPORT, d_yaml=IMPORT)
    text = check(shop, capsys)
    assert "/a.yaml, /b.yaml aren't connected to /c.yaml" in text


def test_exceptions_of_the_project(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shop = folder(tmp_path / "shop", a_yaml=OPEN)
    folder(
        shop,
        **{".cfn-review-exceptions_yaml": "rules: [{match: '*', action: suppress, reason: demo}]"},
    )
    assert main([str(shop), "--format", "summary"]) == 0


def test_one_template_in_a_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shop = folder(tmp_path / "shop", only_yaml=OPEN)
    assert check(shop, capsys) == "shop  1 template\n  /only.yaml\n"
    main([str(shop)])
    assert "# Review of only.yaml" in capsys.readouterr().out


def test_a_stacks_file_decides(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    listed = "stacks: {shop: {template: a.yaml, parameters: {P: x}}}"
    template = "Parameters: {P: {Type: String}}\n" + TOPIC
    shop = folder(tmp_path / "shop", stacks_yaml=listed, a_yaml=template, b_yaml=TOPIC)
    text = check(shop, capsys)
    assert "a.yaml" in text
    assert "b.yaml" not in text
    assert "The stacks come from /stacks.yaml" in text


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({"a_json": "{}"}, "no CloudFormation template in this folder"),
        ({"a_yaml": "Resources: ["}, "no template in this folder can be read. a.yaml"),
        ({"stacks_yaml": "stacks: 3"}, "stacks.yaml: line 1: 'stacks' must have a name"),
        (
            {"a_yaml": EXPORT, "b_yaml": EXPORT, "c_yaml": IMPORT},
            "If they are two versions of the same stack",
        ),
    ],
)
def test_an_error_says_what_to_do(
    files: dict[str, str], message: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([str(folder(tmp_path / "shop", **files))]) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("arguments", [["--check", "a.yaml"], [str(ROOT / "docs"), "a.yaml"]])
def test_wrong_use(arguments: list[str]) -> None:
    with pytest.raises(SystemExit):
        main(arguments)


def test_file_names_can_not_control_the_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = check(folder(tmp_path / "shop", **{"a\x1b[2J_yaml": TOPIC, "b_yaml": TOPIC}), capsys)
    assert "\x1b" not in text


def test_a_file_name_is_no_command_for_github(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = check(folder(tmp_path, **{"::error::x_yaml": TOPIC, "b_yaml": TOPIC}), capsys)
    assert not any(line.strip().startswith("::") for line in text.splitlines())


def test_the_same_export_twice_is_said_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    more = EXPORT.replace("}}}", "}}, P: {Value: x, Export: {Name: other}}}")
    text = check(folder(tmp_path, a_yaml=more, b_yaml=more), capsys)
    assert text.count("which AWS refuses in one region") == 1
    assert "a and b both export 'same' (and 1 more)" in text


def test_groups_of_stacks() -> None:
    stacks = [
        StackNote("a", "a", "", ()),
        StackNote("b", "b", "", ("c",)),
        StackNote("c", "c", "", ()),
        StackNote("c/d", "d", "c", ()),
        StackNote("e", "e", "", ("d", "b")),
    ]
    assert [sorted(group) for group in connected(stacks)] == [["b", "c", "c/d", "e"], ["a"]]


# --- the reports for people ---------------------------------------------------------------


def html_of(path: Path, capsys: pytest.CaptureFixture[str], *more: str) -> str:
    main([str(path), "--format", "html", *more])
    return capsys.readouterr().out


def test_the_page_needs_nothing_else(capsys: pytest.CaptureFixture[str]) -> None:
    page = html_of(ROOT / "tests/fixtures/weak-template.yaml", capsys)
    assert "default-src 'none'" in page
    assert not re.search(r"<(script|img|link|iframe|form)\b|\bsrc=|@import|url\(|\bon\w+=", page)
    for target in re.findall(r'href="([^"]+)"', page):
        assert target.startswith("https://docs.aws.amazon.com/") or f'id="{target[1:]}"' in page
    ids = re.findall(r'\bid="([^"]+)"', page)
    assert len(ids) == len(set(ids))
    assert "Kesa2024" not in page


def test_a_template_can_not_change_the_page(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evil = "<script>alert(1)</script>\"'&"
    text = OPEN.replace("  Group:", f"  {evil!r}:".replace("\\'", "''"))
    (tmp_path / "a.yaml").write_text(text)
    page = html_of(tmp_path / "a.yaml", capsys)
    assert "<script" not in page
    assert "&lt;script&gt;" in page


def test_every_part_of_the_page(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    more = "  Q: {Type: 'AWS::Fake::Thing'}\n  Extra: {Type: 'AWS::SNS::Topic', Condition: Never}\n"
    more += "Conditions: {Never: !Equals [a, b]}\n"
    shop = folder(tmp_path / "shop", a_yaml=OPEN + more, b_yaml=PARENT)
    page = html_of(shop, capsys)
    for part in (
        "Not ready",
        "Fix these first",
        "By stack",
        "Connections that could not be made",
        '<span>Types without rules</span><span class="soft">2 types<',
        "<h2>Not part of this scenario</h2>",
        '<span>Resources left out</span><span class="soft">1 resource<',
        "AWS::Fake::Thing",
    ):
        assert part in page, part
    folder(tmp_path / "good", a_yaml=TOPIC)
    assert "Fix these first" not in html_of(tmp_path / "good", capsys)


def test_long_lists_do_not_hide_the_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    names = [f"P{number}" for number in range(4)]
    text = "Parameters:\n" + "".join(f"  {n}: {{Type: String, Default: ''}}\n" for n in names)
    text += "Conditions:\n" + "".join(f"  C{n}: !Equals [!Ref {n}, a]\n" for n in names)
    text += OPEN + "".join(f"  T{n}: {{Type: 'AWS::SNS::Topic', Condition: C{n}}}\n" for n in names)
    (tmp_path / "a.yaml").write_text(text)
    page = html_of(tmp_path / "a.yaml", capsys)
    assert '<a href="#values">4 values</a>' in page
    assert page.index("Not ready") < page.index("<span>P0</span>")
    stacks = {f"s{number}_yaml": TOPIC for number in range(9)}
    assert "<span>9 stacks</span>" in html_of(folder(tmp_path / "nine", **stacks), capsys)


def test_a_link_opens_the_finding(capsys: pytest.CaptureFixture[str]) -> None:
    """Browsers open closed details only for a link to something inside them."""
    page = html_of(ROOT / "examples/shop", capsys)
    assert '<div class="part" id="medium-OPS-001">' in page
    assert not re.search(r"<details[^>]* id=", page)


def test_a_rule_is_explained(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--explain", "rel-016"]) == 0
    text = capsys.readouterr().out
    assert text.startswith("REL-016 AWS service without permission to deliver\n")
    assert "Why it matters" in text
    assert "https://docs.aws" in text
    assert main(["--explain", "lab-001"]) == 0
    assert main(["--explain", "x"]) == 2


def test_the_example_needs_all_its_files(capsys: pytest.CaptureFixture[str]) -> None:
    shop = ROOT / "examples" / "shop"
    assert main([str(shop), "--format", "summary"]) == 1
    assert "SEC-006" in capsys.readouterr().out
    for path in shop.rglob("*.yaml"):
        assert main([str(path), "--format", "summary"]) == 0, path


def test_a_clash_names_the_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shop = folder(tmp_path / "shop", a__x_yaml=EXPORT, b__x_yaml=EXPORT, c_yaml=IMPORT)
    main([str(shop)])
    said = capsys.readouterr().err.replace(str(shop), "")
    assert "which AWS refuses (see /a/x.yaml, /b/x.yaml)" in said


def test_the_page_closes_what_it_opens(capsys: pytest.CaptureFixture[str]) -> None:
    opened: list[str] = []

    class Reader(HTMLParser):
        def handle_starttag(self, tag: str, attrs: object) -> None:
            if tag not in ("meta", "br"):
                opened.append(tag)

        def handle_endtag(self, tag: str) -> None:
            assert opened.pop() == tag

    for name in ("tests/fixtures/weak-app.yaml", "examples/stacks"):
        Reader().feed(html_of(ROOT / name, capsys))
        assert opened == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root may open everything")
@pytest.mark.parametrize("mode", [0o000, 0o400])
def test_a_folder_that_may_not_be_opened_is_named(
    mode: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "a.yaml").write_text("Resources: {A: {Type: 'AWS::S3::Bucket'}}\n")
    closed = tmp_path / "closed"
    closed.mkdir()
    (closed / "b.yaml").write_text("Resources: {B: {Type: 'AWS::S3::Bucket'}}\n")
    closed.chmod(mode)
    try:
        assert main([str(tmp_path), "--check"]) == 0
    finally:
        closed.chmod(0o700)
    assert "closed may not be opened" in capsys.readouterr().out


def test_one_template_with_a_nested_stack_that_is_not_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "main.yaml").write_text(
        "Resources: {N: {Type: 'AWS::CloudFormation::Stack', "
        "Properties: {TemplateURL: 'https://example.com/n.yaml'}}}\n"
    )
    said = "N is a nested stack whose template was not given"
    main([str(tmp_path), "--check"])
    assert said in capsys.readouterr().out
    for form in ("markdown", "html", "json", "sarif"):
        main([str(tmp_path / "main.yaml"), "--format", form])
        assert said in capsys.readouterr().out, form
