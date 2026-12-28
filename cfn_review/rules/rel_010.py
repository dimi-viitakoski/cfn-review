"""REL-010: a Fargate task in a place where it can't download its container image.

Only Fargate: with servers of your own, the server downloads the image, not the task.
"""

from collections.abc import Iterator

from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
    negate,
    to_text,
)
from cfn_review.network import build_network
from cfn_review.workers import find_workers, has_endpoint, is_cut_off, is_fargate, why_cut_off

ENDPOINTS = ("ecr.api", "ecr.dkr", "s3")
"""What a task needs to get an image from Amazon ECR without the internet."""
SUBNETS = ("NetworkConfiguration", "AwsvpcConfiguration", "Subnets")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    has_endpoints = {name: has_endpoint(architecture, name) for name in ENDPOINTS}
    for worker in find_workers(architecture).values():
        service = worker.resource
        if service.type != "AWS::ECS::Service" or to_text(service.get("DesiredCount")) == "0":
            continue
        answer = all_of(
            [
                is_fargate(service),
                is_cut_off(architecture, network, worker),
                negate(all_of(has_endpoints.values())),
            ]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(service, SUBNETS, answer)
        elif answer:
            missing = [name for name in ENDPOINTS if has_endpoints[name] is False]
            text = f"there is no VPC endpoint for {' or '.join(missing)} either"
            steps = why_cut_off(architecture, network, worker)
            yield Problem(service, SUBNETS, (*steps, Evidence(text, service.line_of(*SUBNETS))))


RULE = Rule(
    id="REL-010",
    title="Container that can't fetch its image",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The containers never start. Fargate has to download the image first, and from this "
    "subnet it can't reach any place that has it.",
    fix="In a public subnet, set AssignPublicIp to ENABLED: it's off unless you turn it on. In a "
    "private subnet, add a route to a NAT gateway, or VPC endpoints for ecr.api, ecr.dkr and S3 "
    "when the image is in Amazon ECR. A NAT gateway and the two ECR endpoints have an hourly "
    "price. The change starts new tasks.",
    example="""
AwsvpcConfiguration:
  AssignPublicIp: ENABLED
  Subnets:
    - !Ref PublicSubnetA
    - !Ref PublicSubnetB
""",
    docs="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-networking.html",
    check=check,
)
