"""The limits of the standard AWS Academy Learner Lab, shared by the LAB rules.

From the guide inside the lab, last updated on GUIDE_DATE. It has no official public page, and an
instructor may have changed the limits. Public copies, some of them older:

- https://cyberlab.pacific.edu/courses/comp175/resources/aws-academy (service list of 2021)
- https://www.its.umich.edu/computing/virtualization-cloud/amazon-web-services/aws-academy-learner-lab

When the guide changes: update the date and the values here, then run the tests.
"""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import ABSENT, Architecture, Resource, Seq, to_text

PROFILE = "learner-lab"
GUIDE_DATE = "2025-06-24"
GUIDE = f"the guide of the standard lab ({GUIDE_DATE})"
OTHER_LAB = (
    "If your instructor changed this limit, accept the finding with an exception that says so."
)

SERVER_SIZES = ("nano", "micro", "small", "medium", "large")
DATABASE_SIZES = ("nano", "micro", "small", "medium")
VOLUME_TYPES = ("gp2", "gp3", "sc1", "standard")
PROVISIONED = ("io1", "io2")
MAX_VOLUME = 100
"""In GB, for a volume and for a database."""
MAX_SERVERS = 9
"""Running at the same time in one region. More are terminated."""
CLOSING_SERVERS = 20
"""From this number the lab closes the account and deletes everything in it."""

Path = tuple[str | int, ...]


def launch_settings(architecture: Architecture) -> Iterator[tuple[Resource, Path]]:
    """Every place that describes how a server starts."""
    for resource in architecture.of_type(
        "AWS::EC2::Instance", "AWS::AutoScaling::LaunchConfiguration"
    ):
        yield resource, ()
    for template in architecture.of_type("AWS::EC2::LaunchTemplate"):
        yield template, ("LaunchTemplateData",)


def items(resource: Resource, *path: str | int) -> Iterator[Path]:
    """The path of each item in a list. A list that is unknown counts as one item."""
    value: Any = resource.get(*path)
    if isinstance(value, Seq):
        yield from ((*path, number) for number in range(len(value)))
    elif value is not ABSENT:
        yield path


def safe_name(value: Any) -> str:
    """A size or type for the report, unless it doesn't look like one."""
    text = to_text(value) or ""
    return text if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,24}", text) else "something else"
