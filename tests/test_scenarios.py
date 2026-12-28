import pytest

from cfn_review.scenarios import ScenarioError, build_scenario, parse_overrides
from cfn_review.template import parse

TEMPLATE = parse(
    "Parameters:\n  Env: {Type: String, Default: dev, AllowedValues: [dev, prod]}\n"
    "  Name: {Type: String}\n  Zones: {Type: CommaDelimitedList, AllowedValues: [a, b]}\n"
    "Resources: {R: {Type: T}}"
)


def test_defaults_and_overrides() -> None:
    assert build_scenario(TEMPLATE).values == {"Env": "dev"}
    chosen = build_scenario(TEMPLATE, {"Env": "prod", "Name": "", "Zones": "a, b"})
    assert chosen.values == {"Env": "prod", "Name": "", "Zones": "a, b"}


@pytest.mark.parametrize(
    ("overrides", "message"),
    [({"Other": "s3cret"}, "no parameter"), ({"Env": "s3cret"}, "AllowedValues"),
     ({"Zones": "a,s3cret"}, "AllowedValues")],
)  # fmt: skip
def test_wrong_values_are_refused_without_repeating_them(overrides, message) -> None:
    with pytest.raises(ScenarioError, match=message) as error:
        build_scenario(TEMPLATE, overrides)
    assert "s3cret" not in str(error.value)


def test_parse_overrides() -> None:
    assert parse_overrides(["A=1", "B=x=y", "C="]) == {"A": "1", "B": "x=y", "C": ""}
    for bad in (["A"], ["=1"], ["A=1", "A=2"]):
        with pytest.raises(ScenarioError):
            parse_overrides(bad)
