from pathlib import Path
from typing import Any

import pytest

from cfn_review.model import ABSENT, Architecture, AttributeRef, ResourceRef, Unknown, ZoneList
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import TemplateError, load, parse

HEAD = """
Parameters:
  Env: {Type: String, Default: dev}
  Port: {Type: Number, Default: 3306}
  Flag: {Type: String, Default: true}
  Missing: {Type: String}
  Zones: {Type: CommaDelimitedList, Default: 'a, b'}
  NoZones: {Type: CommaDelimitedList, Default: ''}
  Ami: {Type: 'AWS::SSM::Parameter::Value<String>', Default: /ami}
  Dynamic: {Type: String, Default: '{{resolve:ssm:x}}'}
Mappings:
  Sizes:
    dev: {Type: small, Zones: [x, y]}
    '123': {Type: big}
Conditions:
  IsDev: !Equals [!Ref Env, dev]
  IsProd: !Not [!Condition IsDev]
  Maybe: !Equals [!Ref Missing, x]
  FlagSet: !Equals [!Ref Flag, 'true']
  DevOrMaybe: !Or [!Condition Maybe, !Condition IsDev]
  ProdAndMaybe: !And [!Condition Maybe, !Condition IsProd]
  LoopA: !Condition LoopB
  LoopB: !Not [!Condition LoopA]
  Broken: !Equals [a]
Resources:
  Other: {Type: T}
  ProdOnly: {Type: T, Condition: IsProd}
  MaybeThere: {Type: T, Condition: Maybe}
  R:
    Type: T
    Properties:
"""


def build(body: str, **overrides: str) -> Architecture:
    template = parse(HEAD + "\n".join("      " + line for line in body.splitlines()))
    return resolve(template, build_scenario(template, overrides))


def value(expression: str, **overrides: str) -> Any:
    return build(f"A: {expression}", **overrides).resources["R"].get("A")


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("!Ref Env", "dev"),
        ("!Ref Port", "3306"),
        ("!Ref Zones", ["a", "b"]),
        ("!Ref Other", ResourceRef("Other")),
        ("!Ref MaybeThere", ResourceRef("MaybeThere")),
        ("!GetAtt Other.Endpoint.Port", AttributeRef("Other", "Endpoint.Port")),
        ("{'Fn::GetAtt': [Other, Arn]}", AttributeRef("Other", "Arn")),
        ("!Ref AWS::NoValue", ABSENT),
        ("!Sub 'x-${Env}-${Port}'", "x-dev-3306"),
        ("!Sub 'x-${!Env}'", "x-${Env}"),
        ("!Sub ['${Env}-${B}', {B: !Ref Port}]", "dev-3306"),
        ("!Sub ['${Env}', {Env: mine}]", "mine"),
        ("!Sub '${Other}'", ResourceRef("Other")),
        ("!Sub '${Other.Arn}'", AttributeRef("Other", "Arn")),
        ("!Join ['-', [a, !Ref Env, 1]]", "a-dev-1"),
        ("!Join ['-', !Ref Zones]", "a-b"),
        ("!Join ['', [!Ref Other]]", ResourceRef("Other")),
        ("!Select [1, !Ref Zones]", "b"),
        ("!Select ['0', [a, !Ref Missing]]", "a"),
        ("!FindInMap [Sizes, !Ref Env, Type]", "small"),
        ("!FindInMap [Sizes, 123, Type]", "big"),
        ("!FindInMap [Sizes, dev, Zones]", ["x", "y"]),
        ("!If [IsDev, 1, 2]", 1),
        ("!If [IsProd, 1, 2]", 2),
        ("!If [FlagSet, 1, 2]", 1),
        ("!If [DevOrMaybe, 1, 2]", 1),
        ("!If [ProdAndMaybe, 1, 2]", 2),
        ("!If [IsProd, 1, !Ref AWS::NoValue]", ABSENT),
        ("!If [Maybe, same, same]", "same"),
        ("[a, !Ref AWS::NoValue, b]", ["a", "b"]),
        ("{B: !Ref AWS::NoValue, C: 1}", {"C": 1}),
    ],
)
def test_known_values(expression: str, expected: Any) -> None:
    assert value(expression) == expected


@pytest.mark.parametrize(
    ("expression", "reason"),
    [
        ("!Ref Missing", "'Missing' has no default"),
        ("!Ref NoZones", "empty list"),
        ("!Ref Ami", "Parameter Store"),
        ("!Ref Dynamic", "dynamic reference"),
        ("'{{resolve:secretsmanager:x}}'", "dynamic reference"),
        ("!Ref AWS::Region", "where the stack is deployed"),
        ("!Ref Typo", "'Typo' is not in the template"),
        ("!Ref ProdOnly", "not created in this scenario"),
        ("!GetAtt ProdOnly.Arn", "not created in this scenario"),
        ("!GetAtt Other", "needs a resource and an attribute"),
        ("!Sub '${Env}-${Missing}'", "'Missing' has no default"),
        ("!Sub 'arn:${Other}'", "after deployment"),
        ("!Join ['-', [a, !Ref Missing]]", "'Missing' has no default"),
        ("!Join ['-', [a, !Ref AWS::NoValue]]", "removed item"),
        ("!Select [5, !Ref Zones]", "outside the list"),
        ("!Select [-1, !Ref Zones]", "from 0 and up"),
        ("!Select [0, !GetAZs {Ref: Missing}]", "'Missing' has no default"),
        ("!Join ['-', !GetAZs '']", "known only after deployment"),
        ("!FindInMap [Sizes, !Ref Missing, Type]", "'Missing' has no default"),
        ("!FindInMap [Sizes, prod, Type]", "not in the mapping"),
        ("!If [Maybe, 1, 2]", "'Missing' has no default"),
        ("!If [Maybe, 1, true]", "'Missing' has no default"),
        ("!If [LoopA, 1, 2]", "in a loop"),
        ("!If [Broken, 1, 2]", "can't work out"),
        ("!If [Nope, 1, 2]", "'Nope' is not in the template"),
        ("!ImportValue x", "the tool can't work out Fn::ImportValue"),
        ("{'Fn::Transform': {}, B: 1}", "adds content"),
        ("", "the value is empty"),
    ],
)
def test_unknown_values_say_why(expression: str, reason: str) -> None:
    result = value(expression)
    assert isinstance(result, Unknown)
    assert reason in result.reason


def test_an_override_changes_the_scenario() -> None:
    assert value("!If [IsProd, 1, 2]", Env="prod") == 1
    assert value("!Ref ProdOnly", Env="prod") == ResourceRef("ProdOnly")
    assert value("!If [Maybe, 1, 2]", Missing="x") == 1


def test_resources_follow_their_conditions() -> None:
    result = build("A: 1")
    assert [(r.logical_id, r.condition) for r in result.left_out] == [("ProdOnly", "IsProd")]
    assert isinstance(result.resources["MaybeThere"].exists, Unknown)
    assert result.resources["R"].exists is True


def test_an_unknown_part_leaves_the_rest_known() -> None:
    resource = build("A:\n  - {P: 22, C: !Ref Missing}\nB: 2").resources["R"]
    assert resource.get("A", 0, "P") == 22
    assert isinstance(resource.get("A", 0, "C"), Unknown)
    assert isinstance(resource.get("A", 0, "C", "deeper"), Unknown)
    assert resource.get("A", 5) is ABSENT
    assert resource.get("Z") is ABSENT


def test_lines_survive_and_fall_back_to_the_nearest() -> None:
    template = load(Path(__file__).parent / "fixtures" / "weak-template.yaml")
    result = resolve(template, build_scenario(template))
    group = result.resources["WebSg"]
    assert group.line_of("SecurityGroupIngress", 1, "FromPort") == 23
    assert group.line_of("SecurityGroupIngress", 1, "Missing") == 22
    assert group.line_of("Missing") == 12
    assert result.resources["Db"].get("VPCSecurityGroups") == [ResourceRef("WebSg")]


def test_the_same_input_gives_the_same_result() -> None:
    assert build("A: !Sub '${Env}'\nB: !Ref Missing") == build("A: !Sub '${Env}'\nB: !Ref Missing")


def test_a_small_template_can_not_expand_without_limit() -> None:
    expression = "'xxxxxxxxxx'"
    for _ in range(25):
        expression = f"{{'Fn::Sub': ['${{A}}${{A}}', {{A: {expression}}}]}}"
    with pytest.raises(TemplateError, match="far too much text"):
        value(expression)


def test_very_deep_conditions_give_a_clear_error() -> None:
    links = [
        f"  C{i}: " + "{'Fn::Not': [" * 40 + f"!Condition C{i + 1}" + "]}" * 40 for i in range(99)
    ]
    text = "\n".join(["Conditions:", *links, "  C99: !Equals [a, a]", "Resources: {R: {Type: T}}"])
    template = parse(text)
    with pytest.raises(TemplateError, match="nested too deeply"):
        resolve(template, build_scenario(template))


@pytest.mark.parametrize(
    ("expression", "pieces"),
    [
        ("!Sub 'com.amazonaws.${AWS::Region}.s3'", ("com.amazonaws.", ".s3")),
        ("!Join ['.', [com.amazonaws, !Ref 'AWS::Region', s3]]", ("com.amazonaws.", ".s3")),
        ("!Sub '${Env}-${Other}${Missing}'", ("dev-", "", "")),
        ("!Ref Missing", ()),
    ],
)
def test_a_partly_known_text_keeps_its_known_pieces(
    expression: str, pieces: tuple[str, ...]
) -> None:
    result = value(expression)
    assert isinstance(result, Unknown)
    assert result.pieces == pieces
    assert "amazonaws" not in repr(result)


def test_an_empty_region_in_json_means_the_region_of_the_stack() -> None:
    template = parse(
        '{"Resources": {"G": {"Type": "T", "Properties": {"Z": {"Fn::GetAZs": null}}}}}'
    )
    architecture = resolve(template, build_scenario(template))
    assert architecture.resources["G"].get("Z") == ZoneList("")
