"""Finding the function that a name, an ARN or a link means."""

import pytest

from cfn_review.lambdas import Functions
from cfn_review.model import Unknown
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

ARN = "arn:aws:lambda:eu-west-1:123456789012:function"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("!Ref F", "F"),
        ("!GetAtt F.Arn", "F"),
        ("!Ref Live", "F"),
        ("example", "F"),
        ("'example:live'", "F"),
        (f"'{ARN}:example'", "F"),
        (f"'{ARN}:example:live'", "F"),
        ("!Sub 'arn:aws:lambda:${AWS::Region}:123456789012:function:example'", "F"),
        ("'123456789012:function:example'", "F"),
        ("!Sub '${AWS::AccountId}:function:example'", "F"),
        ("!Sub 'arn:aws:lambda:${AWS::Region}:123456789012:function:${F}'", "F"),
        (f"'{ARN}:other'", None),
        ("!Ref Queue", None),
        ("!Sub 'arn:aws:sqs:${AWS::Region}:123456789012:${Unset}'", None),
        ("!Ref Unset", "unknown"),
        ("!Sub 'arn:aws:lambda:${AWS::Region}:123456789012:function:${Unset}'", "unknown"),
    ],
)
def test_which_function_is_meant(value: str, expected: str | None) -> None:
    template = parse(
        "Parameters: {Unset: {Type: String}}\n"
        "Resources:\n"
        "  F: {Type: 'AWS::Lambda::Function', Properties: {FunctionName: example}}\n"
        "  Live: {Type: 'AWS::Lambda::Alias', Properties: {FunctionName: !Ref F}}\n"
        "  Queue: {Type: 'AWS::SQS::Queue'}\n"
        f"  X: {{Type: 'AWS::Events::Rule', Properties: {{V: {value}}}}}\n"
    )
    architecture = resolve(template, build_scenario(template))
    found = Functions(architecture).find(architecture.resources["X"].get("V"))
    assert ("unknown" if isinstance(found, Unknown) else found) == expected
