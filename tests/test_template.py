import json
from pathlib import Path
from typing import Any

import pytest

from cfn_review.template import MAX_BYTES, TemplateError, load, parse

FIXTURES = Path(__file__).parent / "fixtures"


def properties(body: str) -> Any:
    """The properties of one resource, from lines of YAML."""
    indented = "\n".join("      " + line for line in body.splitlines())
    return (
        parse(f"Resources:\n  R:\n    Type: T\n    Properties:\n{indented}\n")
        .resources["R"]
        .properties
    )


def test_resources_and_properties_know_their_lines() -> None:
    template = load(FIXTURES / "weak-template.yaml")
    assert template.resources["WebSg"].line == 12
    ingress = template.resources["WebSg"].properties["SecurityGroupIngress"]
    assert ingress.lines == [18, 22]
    assert ingress[1].lines["CidrIp"] == 25
    assert template.resources["Db"].properties.lines["PubliclyAccessible"] == 60


def test_short_and_long_forms_are_equal() -> None:
    result = properties(
        "A: !Ref X\nB: {Ref: X}\nC: !Sub '${X}-a'\nD: {'Fn::Sub': '${X}-a'}\n"
        "E: !If [C, !Ref X, 1]\nF: {'Fn::If': [C, {Ref: X}, 1]}\nG: !GetAZs ''"
    )
    assert result["A"] == result["B"] == {"Ref": "X"}
    assert result["C"] == result["D"]
    assert result["E"] == result["F"]
    assert result["G"] == {"Fn::GetAZs": ""}


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("2012-10-17", "2012-10-17"),
        ("22:22", "22:22"),
        ("000000000123", "000000000123"),
        ("1.10", "1.10"),
        ("0x1F", "0x1F"),
        ("1_000", "1_000"),
        ("3306", 3306),
        ("-1", -1),
        ('"-1"', "-1"),
        ("yes", True),
        ('"yes"', "yes"),
        ("", None),
    ],
)
def test_values_are_read_as_written(written: str, expected: Any) -> None:
    value = properties(f"A: {written}")["A"]
    assert value == expected and type(value) is type(expected)


def test_number_like_keys_stay_text() -> None:
    assert list(properties("443: a\n0123: b\nyes: c")) == ["443", "0123", "yes"]


def test_json_reads_like_yaml_with_lines_tabs_and_emoji() -> None:
    body = {"Resources": {"R": {"Type": "T", "Properties": {"A": {"Ref": "X"}, "B": "\t😀/"}}}}
    template = parse(json.dumps(body, indent="\t"))
    resource = template.resources["R"]
    assert resource.properties == {"A": {"Ref": "X"}, "B": "\t😀/"}
    assert (resource.line, resource.properties.lines["A"]) == (3, 6)


def test_parameters() -> None:
    template = parse(
        "Parameters:\n"
        "  P: {Type: String, Default: true, AllowedValues: [true, 1], NoEcho: 'TRUE'}\n"
        "  Q: {Type: Number}\nResources: {R: {Type: T}}"
    )
    p = template.parameters["P"]
    assert (p.default, p.allowed_values, p.no_echo) == ("true", ("true", "1"), True)
    assert template.parameters["Q"].default is None


def test_generated_resources_are_recorded_not_rejected() -> None:
    template = parse("Resources:\n  R: {Type: T}\n  Fn::ForEach::Loop: [X, [a], {}]")
    assert list(template.resources) == ["R"]
    assert template.generated == {"Fn::ForEach::Loop": 3}


def test_windows_line_endings_and_byte_order_mark(tmp_path: Path) -> None:
    path = tmp_path / "t.yaml"
    path.write_bytes(b"\xef\xbb\xbfResources:\r\n  R:\r\n    Type: T\r\n")
    assert load(path).resources["R"].line == 2


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "expected named sections"),
        ("just text", "expected named sections"),
        ("- a", "expected named sections"),
        ("Description: x", "needs a Resources section"),
        ("Resources:", "needs a Resources section"),
        ("Resources: [a]", "line 1: Resources must be"),
        ("Resources:\n  R: {Type: T, Properties: [a]}", "line 2: Properties must be"),
        ("Resources:\n  R: text", "line 2: resource 'R' has no Type"),
        ("Parameters:\n  P: {}\nResources: {R: {Type: T}}", "line 2: parameter 'P' has no Type"),
        ("Resources:\n  R: {Type: T}\n  R: {Type: T}", "line 3: 'R' appears twice"),
        ("Resources:\n  R: [", "not valid YAML or JSON"),
        ("Resources:\n  R: !Reff X", "line 2: unknown tag '!Reff'"),
        ("A: &a {}\nResources:\n  R: *a", "line 3: YAML aliases"),
        (
            "A: !!python/object/apply:os.system [id]\nResources: {R: {Type: T}}",
            "line 1: unsupported value",
        ),
        ("A: !!python/name:os.system ''\nResources: {R: {Type: T}}", "line 1: unsupported value"),
        ("A: \x07", "unreadable characters"),
        ("a: 1\n---\nb: 2", "not valid YAML or JSON"),
        ("A: " + "[" * 150 + "]" * 150, "nested too deeply"),
        ("A: " + "[" * 5000 + "]" * 5000, "nested too deeply"),
        ('{"A": ' + "[" * 200000 + "]" * 200000 + "}", "nested too deeply"),
    ],
)
def test_bad_input_gives_a_clear_error(text: str, message: str) -> None:
    with pytest.raises(TemplateError, match=message.replace("(", r"\(")):
        parse(text)


def test_unreadable_files(tmp_path: Path) -> None:
    with pytest.raises(TemplateError, match="file not found"):
        load(tmp_path / "missing.yaml")
    with pytest.raises(TemplateError, match="can't read the file"):
        load(tmp_path)
    (tmp_path / "binary").write_bytes(b"\xff\xfe\x00")
    with pytest.raises(TemplateError, match="not a UTF-8"):
        load(tmp_path / "binary")
    (tmp_path / "big").write_bytes(b"#" * (MAX_BYTES + 1))
    with pytest.raises(TemplateError, match="larger than 1 MB"):
        load(tmp_path / "big")
