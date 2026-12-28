"""SAM types as the rules see them: like the resources that AWS makes of them."""

import pytest

from cfn_review.engine import find_rules, review
from cfn_review.model import Architecture, Review, target_of
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import TemplateError, parse

RULES = find_rules()


def build(text: str) -> Architecture:
    template = parse(text)
    return resolve(template, build_scenario(template))


def findings(text: str, *rules: str) -> list[tuple[str, str, str, int]]:
    result: Review = review("t", build(text), [rule for rule in RULES if rule.id in rules])
    return [(f.rule.id, f.severity.value, f.resource, f.line) for f in result.findings]


def one(settings: str, more: str = "") -> str:
    return (
        f"Resources:\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n{settings}{more}"
    )


def test_a_resource_wins_from_globals() -> None:
    """The three examples in the SAM guide: values are replaced, maps merged and lists joined."""
    function = build(
        "Globals:\n"
        "  Function:\n"
        "    Runtime: nodejs22.x\n"
        "    Timeout: 180\n"
        "    Environment: {Variables: {STAGE: Production, TABLE: global}}\n"
        "    VpcConfig: {SecurityGroupIds: [sg-1, sg-2]}\n"
        + one(
            "      Runtime: python3.13\n"
            "      Environment: {Variables: {TABLE: own, NEW: hello}}\n"
            "      VpcConfig: {SecurityGroupIds: [sg-3]}\n"
        )
    ).resources["F"]
    assert (function.type, function.get("Runtime")) == ("AWS::Lambda::Function", "python3.13")
    assert function.get("Timeout") == 180
    assert function.line_of("Timeout") == 4
    variables = {"STAGE": "Production", "TABLE": "own", "NEW": "hello"}
    assert function.get("Environment", "Variables") == variables
    assert function.get("VpcConfig", "SecurityGroupIds") == ["sg-1", "sg-2", "sg-3"]


@pytest.mark.parametrize(("ignored", "left"), [("'*'", []), ("[Timeout]", ["Runtime"])])
def test_a_resource_can_refuse_globals(ignored: str, left: list[str]) -> None:
    shared = "Globals: {Function: {Timeout: 9, Runtime: python3.13}}\n"
    text = one("      Role: example\n", f"    IgnoreGlobals: {ignored}\n")
    assert sorted(build(shared + text).resources["F"].properties) == sorted([*left, "Role"])


def test_a_function_in_globals_is_not_mixed_with_a_value() -> None:
    function = build(
        "Globals: {Function: {Environment: !Ref AWS::NoValue}}\n"
        + one("      Environment: {Variables: {A: b}}\n")
    ).resources["F"]
    assert function.get("Environment") == {"Variables": {"A": "b"}}


@pytest.mark.parametrize(
    ("event", "severity"),
    [
        ("{Type: Schedule, Properties: {Schedule: rate(1 day)}}", "low"),
        ("{Type: EventBridgeRule, Properties: {Pattern: {source: [aws.ec2]}}}", "medium"),
        ("{Type: SNS, Properties: {Topic: !Ref Topic}}", "medium"),
        ("{Type: S3, Properties: {Bucket: !Ref Bucket, Events: s3:ObjectCreated:*}}", "medium"),
        ("{Type: SNS, Properties: {Topic: !Ref Topic, SqsSubscription: true}}", ""),
        ("{Type: Api, Properties: {Path: /, Method: get}}", ""),
    ],
)
def test_events_that_nobody_waits_for(event: str, severity: str) -> None:
    more = '  Topic: {Type: "AWS::SNS::Topic"}\n  Bucket: {Type: "AWS::S3::Bucket"}\n'
    text = one(f"      Events:\n        E: {event}\n", more)
    expected = [("REL-005", severity, "F", 2)] if severity else []
    # SAM also adds the permission, so REL-012 has nothing to say.
    assert findings(text, "REL-005", "REL-012") == expected


@pytest.mark.parametrize(
    "safety",
    [
        "DeadLetterQueue: {Type: SQS, TargetArn: !GetAtt Queue.Arn}",
        "EventInvokeConfig: {DestinationConfig: {OnFailure: {Type: SQS}}}",
        "EventInvokeConfig: {DestinationConfig: {OnFailure: {Type: SNS}}}",
        "EventInvokeConfig: {DestinationConfig: {OnFailure: "
        "{Type: SQS, Destination: !GetAtt Queue.Arn}}}",
    ],
)
def test_a_caught_failure(safety: str) -> None:
    event = "      Events: {E: {Type: Schedule, Properties: {Schedule: rate(1 day)}}}\n"
    text = one(f"{event}      {safety}\n", '  Queue: {Type: "AWS::SQS::Queue"}\n')
    assert findings(text, "REL-005") == []
    assert findings(one(event), "REL-005") != []


def test_a_left_out_function_leaves_no_trace_in_the_bucket() -> None:
    event = "{Type: S3, Properties: {Bucket: !Ref Bucket, Events: s3:ObjectCreated:*}}"
    text = one(f"      Events: {{E: {event}}}\n", '  Bucket: {Type: "AWS::S3::Bucket"}\n')
    text = text.replace("Function\n", "Function\n    Condition: Never\n")
    architecture = build("Conditions: {Never: !Equals [a, b]}\n" + text)
    assert list(architecture.resources) == ["Bucket"]
    place = ("NotificationConfiguration", "LambdaConfigurations")
    assert architecture.resources["Bucket"].get(*place) == []


@pytest.mark.parametrize(
    ("policies", "auth", "found"),
    [
        ("AdministratorAccess", "NONE", ["high"]),
        ("[{Statement: [{Effect: Allow, Action: '*', Resource: '*'}]}]", "NONE", ["high"]),
        ("AdministratorAccess", "AWS_IAM", ["medium"]),
        ("[AWSLambdaBasicExecutionRole, {S3ReadPolicy: {BucketName: example}}]", "NONE", []),
    ],
)
def test_an_open_function_url_with_admin_rights(policies: str, auth: str, found: list[str]) -> None:
    text = one(f"      Policies: {policies}\n      FunctionUrlConfig: {{AuthType: {auth}}}\n")
    assert [(level, where) for _, level, where, _ in findings(text, "SEC-008")] == [
        (level, "FRole") for level in found
    ]


def test_an_empty_role_is_no_role() -> None:
    assert "FRole" in build(one("      Role:\n")).resources


def test_a_role_of_its_own_is_kept() -> None:
    role = "arn:aws:iam::123456789012:role/example"
    architecture = build(one(f"      Role: {role}\n"))
    assert list(architecture.resources) == ["F"]
    assert architecture.resources["F"].get("Role") == role


@pytest.mark.parametrize(
    ("preference", "made"),
    [("{Type: Linear10PercentEvery1Minute}", 1), ("{Enabled: false}", 0), ("{Role: example}", 0)],
)
def test_the_role_for_gradual_deployments(preference: str, made: int) -> None:
    resources = build(one(f"      DeploymentPreference: {preference}\n")).resources
    assert ("CodeDeployServiceRole" in resources) == bool(made)


def test_generated_names_can_be_used() -> None:
    architecture = build(
        one("      AutoPublishAlias: live\n", "  X: {Type: T, Properties: {V: !Ref FAliaslive}}\n")
    )
    assert architecture.resources["FAliaslive"].type == "AWS::Lambda::Alias"
    assert "FAliaslive" in str(architecture.resources["X"].get("V"))


def test_a_secret_in_globals() -> None:
    text = (
        "Globals:\n  Function:\n    Environment:\n      Variables:\n        DB_PASSWORD: hunter22\n"
    )
    assert findings(text + one("      Runtime: python3.13\n"), "SEC-003") == [
        ("SEC-003", "critical", "F", 5)
    ]


def test_types_without_a_translation_are_still_named() -> None:
    text = one("      Runtime: python3.13\n", '  App: {Type: "AWS::Serverless::Application"}\n')
    [missed] = review("t", build(text), []).not_looked_at
    assert (missed.type, missed.count) == ("AWS::Serverless::Application", 1)


@pytest.mark.parametrize(
    "settings",
    [
        "      Events: [a]\n",
        "      Events: {E: x, G: {Type: S3}, H: {Type: Schedule}, I: {Type: SNS, Properties: 1}}\n",
        "      Policies: 5\n      FunctionUrlConfig: 1\n      EventInvokeConfig: []\n",
        "      Policies: {Fn::If: [a, b, c]}\n      DeadLetterQueue: x\n",
        "      Fn::If: [a, b, c]\n",
    ],
)
def test_strange_settings_do_not_stop_the_review(settings: str) -> None:
    review("t", build(one(settings)), RULES)


def test_huge_globals_are_refused() -> None:
    variables = "".join(f"        V{n}: x\n" for n in range(2000))
    functions = "".join(f'  F{n}: {{Type: "AWS::Serverless::Function"}}\n' for n in range(300))
    text = f"Globals:\n  Function:\n    Environment:\n      Variables:\n{variables}"
    with pytest.raises(TemplateError, match="far too much"):
        build(f"{text}Resources:\n{functions}")


def test_both_destinations_without_an_address() -> None:
    both = "{OnFailure: {Type: SQS}, OnSuccess: {Type: SNS}}"
    text = one(f"      EventInvokeConfig: {{DestinationConfig: {both}}}\n")
    found = build(text).resources
    name = next(n for n in found if n.endswith("EventInvokeConfig"))
    for when, kind in (("OnFailure", "Queue"), ("OnSuccess", "Topic")):
        address = found[name].get("DestinationConfig", when, "Destination")
        assert (target_of(address) or "").endswith(f"{when}{kind}")
