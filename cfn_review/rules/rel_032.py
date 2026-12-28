"""REL-032: a table that should delete old items, by a field that can't be a time."""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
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
    as_bool,
    to_text,
)

FIELD = ("TimeToLiveSpecification", "AttributeName")
ENABLED = ("TimeToLiveSpecification", "Enabled")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for table in architecture.of_type("AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable"):
        name, enabled = to_text(table.get(*FIELD)), table.get(*ENABLED)
        kind = _kinds(table).get(name or "")
        if name is None or kind in (None, "N") or enabled is ABSENT:
            continue
        answer = all_of([table.exists, as_bool(enabled)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(table, FIELD, answer)
        elif answer:
            text = f"`{name}` has the type {kind}, and a time has to be a number (N)"
            yield Problem(table, FIELD, (Evidence(text, table.line_of(*FIELD)),))


def _kinds(table: Resource) -> dict[str, str | None]:
    """Only the fields of keys have a type in the template."""
    fields = table.get("AttributeDefinitions")
    return {
        to_text(field.get("AttributeName")) or "": to_text(field.get("AttributeType"))
        for field in (fields if isinstance(fields, Seq) else ())
        if isinstance(field, Map)
    }


RULE = Rule(
    id="REL-032",
    title="Time to live (TTL) that never deletes anything",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="DynamoDB deletes an item when the time in this field has passed. It ignores a text, "
    "so nothing is ever deleted, and the table grows and costs more each month.",
    fix="Use a separate field, and let the application write the time there, in seconds "
    "since 1970. DynamoDB allows only one such change per hour. Once it works, "
    "DynamoDB deletes old items for good, without asking.",
    example="""
TimeToLiveSpecification:
  AttributeName: expires_at
  Enabled: true
""",
    docs="https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/"
    "time-to-live-ttl-before-you-start.html",
    check=check,
)
