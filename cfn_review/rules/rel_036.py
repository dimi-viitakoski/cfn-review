"""REL-036: a table that looks for its files in other folders than the ones Firehose makes.

Only for a table that works out its folders itself (partition projection). A crawler finds any.
"""

import re
from collections.abc import Iterator

from cfn_review.lake import deliveries, place_of, setting, tables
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
    to_text,
)

NAMED = re.compile(r"\b\w++=[$!]\{")
"""A folder such as `year=${year}`."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for table in tables(architecture):
        place = place_of(setting(table, "storage.location.template"))
        if place is None or to_text(setting(table, "projection.enabled")) != "true":
            continue
        for stream, name, bucket, prefix in deliveries(architecture):
            path = (name, "Prefix")
            if bucket != place[0] or prefix is None or not prefix.startswith(table.folder):
                continue
            if "!{timestamp" not in prefix or "${" not in place[1]:
                continue
            wants, makes = (NAMED.search(text) is not None for text in (place[1], prefix))
            if wants == makes:
                continue
            answer = all_of([stream.exists, table.resource.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(stream, path, answer)
            elif answer:
                line = table.resource.line_of(
                    "TableInput", "Parameters", "storage.location.template"
                )
                steps = (
                    Evidence(f"it writes to `{prefix}`", stream.line_of(*path)),
                    Evidence(f"{table.resource.logical_id} reads `{place[1]}`", line),
                )
                yield Problem(stream, path, steps)


RULE = Rule(
    id="REL-036",
    title="Glue table with the wrong folder structure",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="The data arrives in S3, but every query finds nothing. There is no error, so it looks "
    "as if there were no data.",
    fix="Use the same folders in Firehose and in the table. The easiest way is to let "
    "Firehose write folders with names, such as year=2026. Files that are already "
    "there stay in their old folders, so move them if you need them.",
    example="""
Prefix: "raw/year=!{timestamp:yyyy}/month=!{timestamp:MM}/"
""",
    docs="https://docs.aws.amazon.com/athena/latest/ug/partition-projection-setting-up.html",
    check=check,
)
