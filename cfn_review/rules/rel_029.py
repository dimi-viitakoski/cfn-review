"""REL-029: a function behind API Gateway that may run longer than the API waits.

Only for a REST API, and not when the API calls the function without waiting for its answer.
"""

from collections.abc import Iterator

from cfn_review.lambdas import Functions
from cfn_review.model import (
    ABSENT,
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
    as_int,
    known_int,
    to_text,
)

LIMIT = 29000
"""Milliseconds. A Regional or private API can get more, when TimeoutInMillis says so as well."""
SPARE = 1000
"""Many people take 30 seconds as a round number. One second more does little harm."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    functions = Functions(architecture)
    reported = set()
    for method in architecture.of_type("AWS::ApiGateway::Method"):
        name = functions.find(method.get("Integration", "Uri"))
        if not isinstance(name, str) or name in reported or _does_not_wait(method):
            continue
        function = functions.all[name]
        limit, timeout = method.get("Integration", "TimeoutInMillis"), function.get("Timeout")
        if timeout is ABSENT:
            continue  # 3 seconds
        waits = LIMIT if limit is ABSENT else known_int(limit)
        runs = as_int(timeout)
        if waits is None:
            continue
        too_long = runs if isinstance(runs, Unknown) else runs * 1000 > waits + SPARE
        answer = all_of([method.exists, function.exists, too_long])
        if answer is False:
            continue
        reported.add(name)
        if isinstance(answer, Unknown):
            yield CouldNotCheck(function, ("Timeout",), answer)
            continue
        steps = (
            Evidence(f"{name} may run for {runs} seconds", function.line_of("Timeout")),
            Evidence(
                f"{method.logical_id} gives up after {waits // 1000} seconds",
                method.line_of("Integration", "Uri"),
            ),
        )
        yield Problem(function, ("Timeout",), steps)


def _does_not_wait(method: Resource) -> bool:
    """Or may not: then a header that can't be read may say so."""
    asks = method.get("Integration", "RequestParameters")
    values = list(asks.values()) if isinstance(asks, Map) else [asks]
    return any(isinstance(value, Unknown) or "Event" in (to_text(value) or "") for value in values)


RULE = Rule(
    id="REL-029",
    title="Function timeout longer than the API timeout",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="API Gateway stops waiting after 29 seconds and answers with a 504 error, but the "
    "function goes on. The user tries again, and the same work is done twice.",
    fix="Set the timeout of the function below 29 seconds, so that both give up together. When "
    "the work really takes longer, put the request in a queue, answer at once, and let the "
    "client ask for the result later. That needs a change in the client.",
    example="""
Timeout: 25
""",
    docs="https://docs.aws.amazon.com/apigateway/latest/developerguide/"
    "api-gateway-execution-service-limits-table.html",
    check=check,
)
