"""REL-037: files that move to an archive while a table still reads them."""

from collections.abc import Iterator

from cfn_review.lake import setting, tables
from cfn_review.model import (
    ABSENT,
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
    to_text,
)

ARCHIVES = ("GLACIER", "DEEP_ARCHIVE")
"""Not GLACIER_IR: from there, files can be read at once."""
RULES = ("LifecycleConfiguration", "Rules")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for table in tables(architecture):
        if setting(table, "read_restored_glacier_objects") is not None:
            continue
        bucket = architecture.resources[table.bucket]
        rules = bucket.get(*RULES)
        for number, item in enumerate(rules if isinstance(rules, Seq) else ()):
            if not isinstance(item, Map) or to_text(item.get("Status")) != "Enabled":
                continue
            if any(name in item for name in ("TagFilters", "ObjectSizeGreaterThan")):
                continue
            prefix = "" if "Prefix" not in item else to_text(item["Prefix"])
            if prefix is None or not table.folder.startswith(prefix):
                continue
            if not _archives(item):
                continue
            path = (*RULES, number)
            answer = all_of([bucket.exists, table.resource.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(bucket, path, answer)
            elif answer:
                name, line = table.resource.logical_id, table.resource.line
                steps = (
                    Evidence("it moves files to an archive", bucket.line_of(*path)),
                    Evidence(f"{name} reads files in `{table.folder or '/'}`", line),
                )
                yield Problem(bucket, path, steps)


def _archives(item: Map) -> bool:
    several, single = item.get("Transitions", ABSENT), item.get("Transition", ABSENT)
    listed = several if isinstance(several, Seq) else (single,)
    return any(
        isinstance(move, Map) and to_text(move.get("StorageClass")) in ARCHIVES for move in listed
    )


RULE = Rule(
    id="REL-037",
    title="Archived files that a table still reads",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="Athena skips archived files without an error. Queries over older data simply give "
    "numbers that are too low.",
    fix="Move the files to GLACIER_IR or STANDARD_IA instead: both are cheap to keep and can "
    "be read at once, but each read costs a little. If nobody asks for old data, keep the "
    "archive and tell the people who write the queries. Files that are archived already must "
    "be restored first.",
    example="""
Transitions:
  - StorageClass: GLACIER_IR
    TransitionInDays: 90
""",
    docs="https://docs.aws.amazon.com/athena/latest/ug/querying-glacier.html",
    check=check,
)
