"""REL-041: a backup plan that looks for a tag which nothing here has.

Reported only when something here has the same tag with another value or other capitals. A plan for
the resources of other stacks stays silent.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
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
    any_of,
    to_text,
)
from cfn_review.own_jobs import tags_of

TAGS = ("BackupSelection", "ListOfTags")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for selection in architecture.of_type("AWS::Backup::BackupSelection"):
        wanted = selection.get(*TAGS)
        if not isinstance(wanted, Seq) or any(
            selection.get("BackupSelection", name) is not ABSENT
            for name in ("Resources", "Conditions")
        ):
            continue
        pairs = [
            (to_text(item.get("ConditionKey")) or "", item.get("ConditionValue", ABSENT))
            for item in wanted
            if isinstance(item, Map)
        ]
        near = [
            (resource, key, value)
            for resource in architecture.resources.values()
            for key, value in tags_of(resource).items()
            if key.lower() in {name.lower() for name, _ in pairs}
        ]
        if not near:
            continue
        picked = any_of(
            _same(value, other) for _, key, value in near for name, other in pairs if key == name
        )
        if picked is True:
            continue
        answer = all_of([selection.exists, *([picked] if isinstance(picked, Unknown) else [])])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(selection, TAGS, answer)
        elif answer:
            steps = [Evidence(f"it looks for {_shown(pairs)}", selection.line_of(*TAGS))]
            steps += [
                Evidence(f"{resource.logical_id} has {_shown([(key, value)])}", resource.line)
                for resource, key, value in near[:3]
            ]
            yield Problem(selection, TAGS, tuple(steps))


def _same(value: Any, other: Any) -> Answer:
    for item in (value, other):
        if isinstance(item, Unknown):
            return item
    return to_text(value) == to_text(other)


def _shown(pairs: list[tuple[str, Any]]) -> str:
    return " or ".join(f"`{key}: {to_text(value)}`" for key, value in pairs)


RULE = Rule(
    id="REL-041",
    title="Backup plan that selects no resources",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The plan runs every day and makes no backup, because no resource has exactly this "
    "tag. Nothing fails, so most people notice on the day they need the backup.",
    fix="Use the same tag on both sides. Capital letters count, and true isn't the same "
    "as yes. Changing a tag interrupts nothing; changing the selection replaces it, "
    "which is quick. From then on you pay for the stored backups.",
    example="""
ListOfTags:
  - ConditionType: STRINGEQUALS
    ConditionKey: Backup
    ConditionValue: "true"
""",
    docs="https://docs.aws.amazon.com/aws-backup/latest/devguide/assigning-resources.html",
    check=check,
)
