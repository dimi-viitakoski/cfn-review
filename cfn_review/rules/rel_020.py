"""REL-020: an API method asks for an API key, but no key can work.

A key works only through a usage plan. Silent when there is a plan without any key: then the keys
are probably made by hand.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
    as_bool,
)

KEY, PLAN, LINK = (
    "AWS::ApiGateway::ApiKey",
    "AWS::ApiGateway::UsagePlan",
    "AWS::ApiGateway::UsagePlanKey",
)
REQUIRED = ("ApiKeyRequired",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    keys, plans = architecture.of_type(KEY), architecture.of_type(PLAN)
    if architecture.generated or architecture.of_type(LINK) or (plans and not keys):
        return
    if any(key.get("StageKeys") is not ABSENT for key in keys):
        return  # the old way, without a usage plan
    for method in architecture.of_type("AWS::ApiGateway::Method"):
        value = method.get(*REQUIRED)
        answer = all_of([method.exists, value is not ABSENT and as_bool(value)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(method, REQUIRED, answer)
        elif answer:
            text = "the template has no API key and no usage plan"
            if keys:
                text = f"{keys[0].logical_id} belongs to no usage plan"
            line = keys[0].line if keys else method.line
            steps = (
                Evidence(f"{method.logical_id} asks for an API key", method.line_of(*REQUIRED)),
                Evidence(text, line),
            )
            yield Problem(method, REQUIRED, steps)


RULE = Rule(
    id="REL-020",
    title="Required API key without a usage plan",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="Every call to this method gets 403 Forbidden. API Gateway accepts a key only when it "
    "belongs to a usage plan for this stage of the API.",
    fix="Add an API key, a usage plan for the stage, and a UsagePlanKey that joins them. An API "
    "key counts and limits calls, but it isn't a login: use an authorizer for that. If you make "
    "the keys by hand, accept this finding with that reason.",
    example="""
KeyInPlan:
  Type: AWS::ApiGateway::UsagePlanKey
  Properties:
    KeyId: !Ref PartnerKey
    KeyType: API_KEY
    UsagePlanId: !Ref PartnerPlan
""",
    docs="https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html",
    check=check,
)
