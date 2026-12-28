"""REL-012: something should call a Lambda function, but the function doesn't let it.

Silent about a permission that exists but names another source: that would need exact ARNs.
"""

from collections.abc import Iterator
from itertools import chain

from cfn_review.lambdas import Functions, calls, direct_calls
from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
    to_text,
)

SERVICES = {
    "AWS::Events::Rule": "events.amazonaws.com",
    "AWS::S3::Bucket": "s3.amazonaws.com",
    "AWS::SNS::Topic": "sns.amazonaws.com",
    "AWS::SNS::Subscription": "sns.amazonaws.com",
    "AWS::ApiGateway::Method": "apigateway.amazonaws.com",
    "AWS::ApiGateway::Authorizer": "apigateway.amazonaws.com",
    "AWS::ApiGatewayV2::Integration": "apigateway.amazonaws.com",
    "AWS::ApiGatewayV2::Authorizer": "apigateway.amazonaws.com",
    "AWS::ElasticLoadBalancingV2::TargetGroup": "elasticloadbalancing.amazonaws.com",
    "AWS::Cognito::UserPool": "cognito-idp.amazonaws.com",
    "AWS::SecretsManager::RotationSchedule": "secretsmanager.amazonaws.com",
    "AWS::Logs::SubscriptionFilter": "logs.amazonaws.com",
    "AWS::Config::ConfigRule": "config.amazonaws.com",
    "AWS::IoT::TopicRule": "iot.amazonaws.com",
}
ROLES = (
    "RoleArn",
    "Credentials",
    "CredentialsArn",
    "AuthorizerCredentials",
    "AuthorizerCredentialsArn",
)
"""With one of these, the caller uses a role instead of a permission."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    functions = Functions(architecture)
    for caller, path, value in chain(calls(architecture), direct_calls(architecture)):
        name = functions.find(value)
        if not isinstance(name, str) or _has_role(caller, path):
            continue  # not a function of this template, or a role allows it instead
        service = SERVICES[caller.type]
        allowed = _is_allowed(architecture, functions, name, service)
        answer = all_of([caller.exists, functions.all[name].exists, negate(allowed)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(caller, path, answer)
        elif answer:
            text = f"no AWS::Lambda::Permission lets {service} call {name}"
            steps = (
                Evidence(f"{caller.logical_id} should call {name}", caller.line_of(*path)),
                Evidence(text, functions.all[name].line),
            )
            yield Problem(caller, path, steps)


def _has_role(caller: Resource, path: tuple[str | int, ...]) -> bool:
    target = caller.get(*path[:-1])
    return isinstance(target, Map) and any(target.get(name, ABSENT) is not ABSENT for name in ROLES)


def _is_allowed(
    architecture: Architecture, functions: Functions, name: str, service: str
) -> Answer:
    answers: list[Answer] = []
    if architecture.generated:
        answers.append(Unknown("some resources are generated at deploy time"))
    if architecture.of_type("AWS::Lambda::ResourcePolicy"):
        answers.append(Unknown("a resource policy may allow it"))
    for permission in architecture.of_type("AWS::Lambda::Permission"):
        function = functions.find(permission.get("FunctionName"))
        same = function if isinstance(function, Unknown) else function == name
        principal = permission.get("Principal")
        fits = _covers(principal, service)
        answers.append(all_of([permission.exists, same, fits]))
    return any_of(answers)


def _covers(principal: object, service: str) -> Answer:
    """Only the name of another service rules it out. `logs.eu-west-1.amazonaws.com` is an older
    way to write `logs.amazonaws.com`."""
    own = service.split(".")[0] + "."
    if isinstance(principal, Unknown):
        return True if principal.pieces and principal.pieces[0].startswith(own) else principal
    text = to_text(principal) or ""
    return text.startswith(own) or not text.endswith(".amazonaws.com")


RULE = Rule(
    id="REL-012",
    title="Trigger that isn't allowed to call its function",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The function never runs. With EventBridge and SNS the deployment succeeds and the events "
    "are lost, and visitors of an API get an error 500. S3 tests the permission first, so there "
    "the deployment fails.",
    fix="Add an AWS::Lambda::Permission for the service, limited with SourceArn. S3 needs it "
    "before the bucket exists: use SourceAccount there instead, and give the bucket a DependsOn.",
    example="""
AllowSchedule:
  Type: AWS::Lambda::Permission
  Properties:
    FunctionName: !Ref Report
    Action: lambda:InvokeFunction
    Principal: events.amazonaws.com
    SourceArn: !GetAtt Daily.Arn
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/permissions-function-services.html",
    check=check,
)
