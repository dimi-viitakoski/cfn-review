"""PERF-001: storage of an older generation than the one AWS recommends."""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    to_text,
)

Path = tuple[str | int, ...]
BETTER_VOLUME = {"gp2": "gp3", "standard": "gp3"}
BETTER_DATABASE = {"gp2": "gp3", "standard": "gp3", "io1": "io2"}
DISKS: dict[str, Path] = {
    "AWS::EC2::Instance": ("BlockDeviceMappings",),
    "AWS::EC2::LaunchTemplate": ("LaunchTemplateData", "BlockDeviceMappings"),
    "AWS::AutoScaling::LaunchConfiguration": ("BlockDeviceMappings",),
}


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for volume in architecture.of_type("AWS::EC2::Volume"):
        if volume.get("VolumeType") is ABSENT:
            text = f"{volume.logical_id} sets no type, and then it is gp2; gp3 is newer"
            yield Problem(volume, (), (Evidence(text, volume.line),))
        else:
            yield from _check_type(volume, ("VolumeType",), BETTER_VOLUME)
    for database in architecture.of_type("AWS::RDS::DBInstance"):
        yield from _check_type(database, ("StorageType",), BETTER_DATABASE)  # default: gp3
    for machine in architecture.of_type(*DISKS):
        path = DISKS[machine.type]
        disks = machine.get(*path)
        if isinstance(disks, Unknown):
            yield CouldNotCheck(machine, path, disks)
        # A disk without a type may get it from the image, so it's left alone.
        for index in range(len(disks) if isinstance(disks, Seq) else 0):
            yield from _check_type(machine, (*path, index, "Ebs", "VolumeType"), BETTER_VOLUME)


def _check_type(
    resource: Resource, path: Path, better: dict[str, str]
) -> Iterator[Problem | CouldNotCheck]:
    value: Any = resource.get(*path)
    old = to_text(value) or ""
    if isinstance(value, Unknown):
        yield CouldNotCheck(resource, path, value)
    elif old in better:
        text = f"{resource.logical_id} uses {old}; {better[old]} is newer"
        yield Problem(resource, path, (Evidence(text, resource.line_of(*path)),))


RULE = Rule(
    id="PERF-001",
    title="Previous-generation storage type",
    pillar=Pillar.PERFORMANCE_EFFICIENCY,
    severity=Severity.LOW,
    why="The older type gives less for your money. gp3 costs about 20% less per GiB than gp2 as an "
    "EC2 disk. It is also fast at any size, while a small gp2 disk gets slow once its burst is "
    "used up.",
    fix="Choose the newer type. You can change a separate volume while it is in use. If "
    "the disk is written inside an EC2 instance, the change replaces the instance and"
    " what is on it. A database stays available, except for a short downtime when it "
    "leaves the oldest type, standard. Compare the speed first if the disk is very "
    "large.",
    example="""
VolumeType: gp3
""",
    docs="https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html",
    check=check,
)
