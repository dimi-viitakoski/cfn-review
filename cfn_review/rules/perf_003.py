"""PERF-003: an index of a table that can take fewer writes than the table itself."""

from collections.abc import Iterator

from cfn_review.model import (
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
    all_of,
    known_int,
    to_text,
)

INDEXES = ("GlobalSecondaryIndexes",)
WRITES = ("ProvisionedThroughput", "WriteCapacityUnits")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for table in architecture.of_type("AWS::DynamoDB::Table"):
        indexes, writes = table.get(*INDEXES), known_int(table.get(*WRITES))
        if writes is None or to_text(table.get("BillingMode")) == "PAY_PER_REQUEST":
            continue
        for number in range(len(indexes) if isinstance(indexes, Seq) else 0):
            path = (*INDEXES, number, *WRITES)
            own = known_int(table.get(*path))
            if own is None or own >= writes or _is_scaled(architecture, table):
                continue
            answer = all_of([table.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(table, path, answer)
            elif answer:
                name = to_text(table.get(*INDEXES, number, "IndexName"))
                steps = (
                    Evidence(f"the table takes {writes} writes a second", table.line_of(*WRITES)),
                    Evidence(f"its index {name} takes {own}", table.line_of(*path)),
                )
                yield Problem(table, path, steps)


def _is_scaled(architecture: Architecture, table: Resource) -> bool:
    """Scaling may change these numbers at any time."""
    targets = architecture.of_type("AWS::ApplicationAutoScaling::ScalableTarget")
    return any(to_text(item.get("ServiceNamespace")) in (None, "dynamodb") for item in targets)


RULE = Rule(
    id="PERF-003",
    title="Index with less write capacity than its table",
    pillar=Pillar.PERFORMANCE_EFFICIENCY,
    severity=Severity.MEDIUM,
    why="Every write to the table is also written to its index. When the index can't keep up, "
    "DynamoDB refuses writes to the table itself, although the table has room.",
    fix="Give the index at least as much write capacity as the table, or switch both to "
    "on-demand. Then you pay per request and don't have to choose a capacity. For a "
    "steady load, fixed capacity is usually cheaper. Neither change stops the table.",
    example="""
ProvisionedThroughput:
  ReadCapacityUnits: 5
  WriteCapacityUnits: 5
""",
    docs="https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html",
    check=check,
)
