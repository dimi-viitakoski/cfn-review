"""SUS-001: a function on x86 that may run on arm64 as well.

Left out: container images, which must be built for one architecture, and functions that CloudFront
runs (Lambda@Edge), which can't use arm64.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.lambdas import Functions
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
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
    to_text,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    functions = Functions(architecture)
    at_edge, any_at_edge = _at_edge(architecture, functions)
    for name, function in functions.all.items():
        kind = function.get("PackageType")
        is_image = kind if isinstance(kind, Unknown) else to_text(kind) == "Image"
        excluded = any_of([is_image, name in at_edge, any_at_edge])
        answer = all_of([_is_x86(function), negate(excluded)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(function, ("Architectures",), answer)
        elif answer:
            line = function.line_of("Architectures")
            step = Evidence(f"{name} runs on x86_64", line)
            yield Problem(function, ("Architectures",), (step,))


def _is_x86(function: Resource) -> Answer:
    listed = function.get("Architectures")
    if isinstance(listed, Unknown):
        return listed
    if not isinstance(listed, Seq):
        return True  # the default
    return any_of(i if isinstance(i, Unknown) else to_text(i) == "x86_64" for i in listed)


def _at_edge(architecture: Architecture, functions: Functions) -> tuple[set[str], Answer]:
    """The functions that CloudFront runs, and whether any other may be one of them."""
    known: set[str] = set()
    loose: list[Answer] = []
    for distribution in architecture.of_type("AWS::CloudFront::Distribution"):
        for value in _edge_arns(distribution):
            function = functions.find(value)
            if isinstance(function, Unknown):
                loose.append(function)
            elif function:
                known.add(function)
    return known, any_of(loose)


def _edge_arns(distribution: Resource) -> Iterator[Any]:
    config = "DistributionConfig"
    behaviors = [distribution.get(config, "DefaultCacheBehavior")]
    more = distribution.get(config, "CacheBehaviors")
    behaviors += list(more) if isinstance(more, Seq) else [more]
    for behavior in behaviors:
        links = _child(behavior, "LambdaFunctionAssociations")
        for link in links if isinstance(links, Seq) else [links]:
            arn = _child(link, "LambdaFunctionARN")
            if arn is not ABSENT:
                yield arn


def _child(value: Any, name: str) -> Any:
    if isinstance(value, Unknown):
        return value
    return value.get(name, ABSENT) if isinstance(value, Map) else ABSENT


RULE = Rule(
    id="SUS-001",
    title="Lambda function that could run on arm64",
    pillar=Pillar.SUSTAINABILITY,
    severity=Severity.INFO,
    why="AWS's own arm64 processors usually do the same work for less money and energy. Nothing is "
    "wrong with x86_64: this is an easy thing to try.",
    fix="Set the architecture to arm64 and test the function. Plain Python or Node.js code usually "
    "runs unchanged. Compiled code, layers and libraries with compiled parts must be made for "
    "arm64 too, or the function fails when it starts.",
    example="""
Architectures:
  - arm64
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html",
    check=check,
)
