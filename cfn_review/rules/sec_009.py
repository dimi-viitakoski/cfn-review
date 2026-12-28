"""SEC-009: a user pool for logging in, and an API next to it that never asks for a login.

Silent when anything else in the template works with the pool or its client: a function may check
the login itself, a load balancer may, or an identity pool may use it.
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
    to_text,
)
from cfn_review.uses import users_of

POOL = "AWS::Cognito::UserPool"
"""Also the start of every type that only belongs to a pool, such as its client or its domain."""
ROUTES = {"AWS::ApiGateway::Method": "HttpMethod", "AWS::ApiGatewayV2::Route": "RouteKey"}
TYPE = ("AuthorizationType",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    routes = [
        r for r in architecture.of_type(*ROUTES) if to_text(r.get(ROUTES[r.type])) != "OPTIONS"
    ]
    if architecture.generated or not routes or not all(map(_is_open, routes)):
        return
    for pool in architecture.of_type(POOL):
        if pool.exists is not True or _is_used(architecture, pool):
            continue
        names = " and ".join(route.logical_id for route in routes[:2])
        more = f" and {len(routes) - 2} more" if len(routes) > 2 else ""
        steps = (
            Evidence(f"nothing uses {pool.logical_id} to check a login", pool.line),
            Evidence(f"everyone may call {names}{more}", routes[0].line_of(*TYPE)),
        )
        yield Problem(pool, (), steps)


def _is_open(route: Resource) -> bool:
    kind = route.get(*TYPE)
    return route.exists is True and (kind is ABSENT or to_text(kind) == "NONE")


def _is_used(architecture: Architecture, pool: Resource) -> bool:
    todo, seen = [pool.logical_id], {pool.logical_id}
    while todo:
        for user in users_of(architecture, todo.pop()):
            if not user.type.startswith(POOL):
                return True
            if user.logical_id not in seen:
                seen.add(user.logical_id)
                todo.append(user.logical_id)
    return False


RULE = Rule(
    id="SEC-009",
    title="User pool that the API doesn't use",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="Everyone on the internet can call the API without logging in. The user pool stores users "
    "and passwords, but API Gateway asks for a login only when a method has an authorizer.",
    fix="Add an authorizer for the user pool and set it on every method that isn't meant for "
    "everyone. Callers then have to send a token, so change the client at the same time. If your "
    "own code checks the token, accept this finding with that reason.",
    example="""
AuthorizationType: COGNITO_USER_POOLS
AuthorizerId: !Ref LoginCheck
""",
    docs="https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-integrate-with-cognito.html",
    check=check,
)
