"""SEC-016: a container that logs in to the database as its main user.

Only when both get their password from the same secret.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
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
    target_of,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    owners: dict[str, Resource] = {}
    for database in architecture.of_type("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        for name in _links(database.get("MasterUserPassword")):
            owners.setdefault(name, database)
    for task in architecture.of_type("AWS::ECS::TaskDefinition"):
        containers = task.get("ContainerDefinitions")
        for number in range(len(containers) if isinstance(containers, Seq) else 0):
            found = _shared(task, number, owners)
            if found is None:
                continue
            path, owner = found
            answer = all_of([task.exists, owner.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(task, path, answer)
            elif answer:
                steps = (
                    Evidence(
                        f"the password of {owner.logical_id}'s main user is in a secret",
                        owner.line_of("MasterUserPassword"),
                    ),
                    Evidence(f"{task.logical_id} gets the same secret", task.line_of(*path)),
                )
                yield Problem(task, path, steps)


def _shared(
    task: Resource, number: int, owners: dict[str, Resource]
) -> tuple[tuple[str | int, ...], Resource] | None:
    start = ("ContainerDefinitions", number, "Secrets")
    secrets = task.get(*start)
    for place, secret in enumerate(secrets if isinstance(secrets, Seq) else ()):
        for name in _links(secret.get("ValueFrom")) if isinstance(secret, Map) else ():
            if name in owners:
                return (*start, place), owners[name]
    return None


def _links(value: Any) -> tuple[str, ...]:
    links = value.links if isinstance(value, Unknown) else (target_of(value),)
    return tuple(link for link in links if link)


RULE = Rule(
    id="SEC-016",
    title="Application that uses the database master user",
    pillar=Pillar.SECURITY,
    severity=Severity.LOW,
    why="The main user may do everything in the database: drop tables, read all data and "
    "make new users. Anybody who gets into the application can do all of that too.",
    fix="Make a user in the database that may only do what the application needs, with a "
    "secret of its own. CloudFormation can't do that by itself: use a migration script or run "
    "it once by hand. Keep the main user for administration.",
    example="""
Secrets:
  - Name: DB_PASSWORD
    ValueFrom: !Sub "${AppUserSecret}:password::"
""",
    docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.MasterAccounts.html",
    check=check,
)
