"""LAB-003: a disk that is larger or of another type than a Learner Lab allows.

The guide names only gp2 for databases, but gp3 did deploy in a lab, so this stays silent there.
"""

from collections.abc import Iterator

from cfn_review import lab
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
    as_int,
    to_text,
)

Result = Iterator[Problem | CouldNotCheck]


def check(architecture: Architecture) -> Result:
    for volume in architecture.of_type("AWS::EC2::Volume"):
        yield from _check_size(volume, ("Size",))
        yield from _check_type(volume, ("VolumeType",))
    for resource, start in lab.launch_settings(architecture):
        for disk in lab.items(resource, *start, "BlockDeviceMappings"):
            yield from _check_size(resource, (*disk, "Ebs", "VolumeSize"))
            yield from _check_type(resource, (*disk, "Ebs", "VolumeType"))
    for database in architecture.of_type("AWS::RDS::DBInstance"):
        yield from _check_size(database, ("AllocatedStorage",))
        yield from _check_type(database, ("StorageType",), only=lab.PROVISIONED)


def _check_size(resource: Resource, path: lab.Path) -> Result:
    if resource.get(*path) is ABSENT:
        return
    size = as_int(resource.get(*path))
    if isinstance(size, Unknown):
        yield CouldNotCheck(resource, path, size)
    elif size > lab.MAX_VOLUME:
        text = f"{size} GB is more than the {lab.MAX_VOLUME} GB in {lab.GUIDE}"
        yield Problem(resource, path, (Evidence(text, resource.line_of(*path)),))


def _check_type(resource: Resource, path: lab.Path, only: tuple[str, ...] = ()) -> Result:
    """Everything outside the allowed types is a problem, or with `only` just those types."""
    value = resource.get(*path)
    if isinstance(value, Unknown):
        yield CouldNotCheck(resource, path, value)
    elif value is not ABSENT:
        name = to_text(value)
        if name in only if only else name not in lab.VOLUME_TYPES:
            text = f"the type {lab.safe_name(value)} is not allowed by {lab.GUIDE}"
            yield Problem(resource, path, (Evidence(text, resource.line_of(*path)),))


RULE = Rule(
    id="LAB-003",
    title="Disk that a Learner Lab doesn't allow",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.HIGH,
    why="The lab doesn't support this disk, so the deployment probably fails. Going over its "
    "limits can even close your lab account, and everything in it is deleted.",
    fix="Use gp3 with at most 100 GB, which is enough for almost any exercise. A disk can't be "
    "made smaller later: the smaller one is a new disk, so copy your data first. " + lab.OTHER_LAB,
    example="""
VolumeSize: 20
VolumeType: gp3
""",
    docs="https://docs.aws.amazon.com/ebs/latest/userguide/ebs-volume-types.html",
    check=check,
    only_for=lab.PROFILE,
)
