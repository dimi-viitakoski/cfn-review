"""REL-009: a server whose start script downloads something, in a place without a way out.

Reads the script as written. Silent when a way out may exist that the template doesn't show, such
as a proxy named in the script or a route to another network.
"""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    negate,
    to_text,
)
from cfn_review.network import Network, build_network
from cfn_review.workers import Worker, find_workers, has_endpoint, is_cut_off, why_cut_off

START = r"(?:^|[;&|(])[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+)*)?"
FLAGS = r"(?:[ \t]+-\S+)*[ \t]+"
NEARBY = (
    r"169\.254\.|localhost|127\.|10\.|172\.|192\.168\.|\$|\[|[^/\s]*(?:amazonaws\.com|\.internal)"
)
FROM_AWS = re.compile(
    START + rf"(?:yum|dnf|amazon-linux-extras){FLAGS}(?:install|update|upgrade)\b"
    r"|\bcfn-(?:init|signal)\b",
    re.MULTILINE,
)
"""Can work without the internet when the network has the right endpoint."""
FROM_ELSEWHERE = re.compile(
    START
    + rf"(?:apt(?:-get)?{FLAGS}(?:install|update|upgrade)\b"
    + rf"|(?:python3? -m )?pip3?{FLAGS}install\b"
    + rf"|(?:npm|yarn|gem|snap){FLAGS}(?:install|add)\b"
    + r"|docker[ \t]+(?:pull|run)\b"
    + r"|git[ \t]+clone\b[^\n]*https?://"
    + rf"|(?:curl|wget)\b[^\n]*https?://(?!{NEARBY}))",
    re.MULTILINE,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    written = {item.logical_id: item for item in architecture.written if item.type != "Output"}
    reported = set()
    for worker in find_workers(architecture).values():
        settings, path = worker.settings, (*worker.start, "UserData")
        if worker.resource.type == "AWS::ECS::Service" or settings.logical_id in reported:
            continue
        script = written[settings.logical_id].get(*path)
        text = "\n".join(_texts(script))
        command = FROM_ELSEWHERE.search(text) or FROM_AWS.search(text)
        if command is None or "proxy" in text.lower():
            continue
        only_aws = FROM_ELSEWHERE.search(text) is None
        answer = _is_stuck(architecture, network, worker, only_aws)
        if answer is True and _has_choice(script):
            answer = Unknown("its start script has parts that depend on a condition")
        if isinstance(answer, Unknown):
            reported.add(settings.logical_id)
            yield CouldNotCheck(settings, path, answer)
        elif answer:
            reported.add(settings.logical_id)
            name = worker.resource.logical_id
            text = f"the start script of {name} downloads with `{_program(command[0])}`"
            steps = why_cut_off(architecture, network, worker)
            yield Problem(settings, path, (Evidence(text, settings.line_of(*path)), *steps))


def _is_stuck(
    architecture: Architecture, network: Network, worker: Worker, only_aws: bool
) -> Answer:
    answers = [worker.resource.exists, is_cut_off(architecture, network, worker)]
    if only_aws:
        answers += [negate(has_endpoint(architecture, name)) for name in ("s3", "cloudformation")]
    return all_of(answers)


def _program(command: str) -> str:
    """Only its name: the options can hold a password or a token."""
    words = command.strip(" \t;&|(").split()
    return next(word for word in words if word != "sudo" and not word.startswith("-"))


def _has_choice(value: Any) -> bool:
    if isinstance(value, Map):
        return "Fn::If" in value or any(_has_choice(item) for item in value.values())
    return isinstance(value, Seq) and any(_has_choice(item) for item in value)


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from _texts(item)
    elif text := to_text(value):
        yield text


RULE = Rule(
    id="REL-009",
    title="Server can't download what it needs",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The server starts, but its start script waits for downloads that never arrive. AWS shows "
    "the server as running, while the application on it is missing.",
    fix="Give the private subnet a route to a NAT gateway, which has an hourly price. In a public "
    "subnet, give the server a public address instead, which replaces it. Or start from an image "
    "that already contains everything, so nothing has to be downloaded.",
    example="""
RouteToInternet:
  Type: AWS::EC2::Route
  Properties:
    RouteTableId: !Ref PrivateTable
    DestinationCidrBlock: 0.0.0.0/0
    NatGatewayId: !Ref Nat
""",
    docs="https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html",
    check=check,
)
