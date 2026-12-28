"""SEC-017: an HTTP or WebSocket API that changes something for anyone.

checkov has this check only for REST APIs. For HTTP APIs, only routes that can change something
count. A WebSocket API can ask who somebody is only when they connect.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    target_of,
    to_text,
)

KIND = ("AuthorizationType",)
CHANGING = ("POST ", "PUT ", "PATCH ", "DELETE ", "ANY ", "$default")
CONNECT = "$connect"


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    routes = architecture.of_type("AWS::ApiGatewayV2::Route")
    if architecture.of_type("AWS::Cognito::UserPool") and all(map(_is_open, routes)):
        return  # SEC-009 looks at that
    for api in architecture.of_type("AWS::ApiGatewayV2::Api"):
        is_socket = to_text(api.get("ProtocolType")) == "WEBSOCKET"
        found = [
            route
            for route in routes
            if target_of(route.get("ApiId")) == api.logical_id
            and _is_open(route)
            and _matters(to_text(route.get("RouteKey")) or "", is_socket)
        ]
        for route in found[:1]:
            answer = all_of([api.exists, route.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(route, KIND, answer)
            elif answer:
                keys = ", ".join(f"`{to_text(other.get('RouteKey'))}`" for other in found[:5])
                text = f"{api.logical_id} asks for no login at {keys}"
                yield Problem(route, KIND, (Evidence(text, route.line_of(*KIND)),))


def _is_open(route: Resource) -> bool:
    kind = route.get(*KIND)
    return kind is ABSENT or to_text(kind) == "NONE"


def _matters(key: str, is_socket: bool) -> bool:
    return key == CONNECT if is_socket else key.startswith(CHANGING)


RULE = Rule(
    id="SEC-017",
    title="API without authorization",
    pillar=Pillar.SECURITY,
    severity=Severity.MEDIUM,
    why="Everyone who finds the address can call it, change your data and make you pay "
    "for each request. The address isn't a secret, because every browser that uses "
    "the API shows it.",
    fix="Set an authorizer: JWT with a user pool, AWS_IAM, or a function of your own. For a "
    "WebSocket API it belongs on the route $connect. Clients that send no login are refused "
    "from then on, so change them first. If your function checks the caller itself, as with "
    "webhooks, accept this finding with that reason.",
    example="""
AuthorizationType: JWT
AuthorizerId: !Ref Login
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/apigateway-controls.html",
    check=check,
)
