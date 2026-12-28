"""REL-031: a database with `DeletionPolicy: Delete`.

Without the setting, RDS makes a last snapshot. For other databases cfn-lint asks for a choice
(I3011), but it accepts this one. Members of a cluster are left out: the cluster has the data.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
)

SNAPSHOT = "a last snapshot"
KINDS = {
    "AWS::RDS::DBInstance": SNAPSHOT,
    "AWS::RDS::DBCluster": SNAPSHOT,
    "AWS::Redshift::Cluster": SNAPSHOT,
    "AWS::Neptune::DBCluster": SNAPSHOT,
    "AWS::DocDB::DBCluster": SNAPSHOT,
    "AWS::DynamoDB::Table": "the table",
}
"""What the other choices would keep."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for database in architecture.of_type(*KINDS):
        if database.deletion_policy != "Delete":
            continue
        if any(
            database.get(name) is not ABSENT
            for name in ("DBClusterIdentifier", "SourceDBInstanceIdentifier")
        ):
            continue
        answer = all_of([database.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(database, (), answer)
        elif answer:
            text = (
                f"{database.logical_id} has DeletionPolicy Delete, without {KINDS[database.type]}"
            )
            yield Problem(database, (), (Evidence(text, database.line),))


RULE = Rule(
    id="REL-031",
    title="Database that is deleted with the stack",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="When somebody deletes the stack, or takes the database out of the template, all data "
    "is gone at once. The automated backups of the database go with it.",
    fix="Set both policies to Snapshot, or to Retain for a table. The snapshot or table then "
    "stays when the stack is gone, and costs money until you delete it yourself. Deletion "
    "protection is a second lock that also stops mistakes in the console.",
    example="""
Type: AWS::RDS::DBInstance
DeletionPolicy: Snapshot
UpdateReplacePolicy: Snapshot
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/"
    "aws-attribute-deletionpolicy.html",
    check=check,
)
