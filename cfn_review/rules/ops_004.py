"""OPS-004: a server whose image ID is written in the template.

Silent for a parameter or a map with an ID per region: there, somebody already made it changeable.
"""

import re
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
    to_text,
)

IMAGE_ID = re.compile(r"ami-([0-9a-f]{8}|[0-9a-f]{17})")
SETTINGS: dict[str, tuple[str, ...]] = {
    "AWS::EC2::Instance": ("ImageId",),
    "AWS::EC2::LaunchTemplate": ("LaunchTemplateData", "ImageId"),
    "AWS::AutoScaling::LaunchConfiguration": ("ImageId",),
}


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    written = {item.logical_id: item for item in architecture.written if item.type in SETTINGS}
    for server in architecture.of_type(*SETTINGS):
        path = SETTINGS[server.type]
        if not IMAGE_ID.fullmatch(to_text(written[server.logical_id].get(*path)) or ""):
            continue
        if isinstance(server.exists, Unknown):
            yield CouldNotCheck(server, path, server.exists)
        else:
            text = f"{server.logical_id} always starts from the same image, written here"
            yield Problem(server, path, (Evidence(text, server.line_of(*path)),))


RULE = Rule(
    id="OPS-004",
    title="Fixed image ID",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.LOW,
    why="An image ID exists in one region only, so this template fails everywhere else. New "
    "servers also keep starting from the same old image, without later security updates.",
    fix="Let AWS look up the newest image, as below, or make the ID a parameter when you build "
    "images yourself. A new image replaces a server made with AWS::EC2::Instance, and everything "
    "on its root disk is lost.",
    example="""
ImageId: "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"
""",
    docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/finding-an-ami.html",
    check=check,
)
