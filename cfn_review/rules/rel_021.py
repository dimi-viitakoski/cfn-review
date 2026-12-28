"""REL-021: a database with automated backups turned off.

Only when the template says 0. Without the setting, RDS and Redshift keep backups for one day. A
read replica and a member of a cluster are left out, and so is everything when AWS Backup is in the
template.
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
    to_text,
)

DAYS = {
    "AWS::RDS::DBInstance": ("BackupRetentionPeriod",),
    "AWS::Redshift::Cluster": ("AutomatedSnapshotRetentionPeriod",),
}
ELSEWHERE = ("DBClusterIdentifier", "SourceDBInstanceIdentifier", "SourceDBClusterIdentifier")
"""With one of these, the backups are made somewhere else."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    if architecture.of_type("AWS::Backup::BackupSelection"):
        return
    for database in architecture.of_type(*DAYS):
        path = DAYS[database.type]
        days = database.get(*path)
        if days is ABSENT or any(database.get(name) is not ABSENT for name in ELSEWHERE):
            continue
        answer = all_of(
            [database.exists, days if isinstance(days, Unknown) else to_text(days) == "0"]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(database, path, answer)
        elif answer:
            text = f"{database.logical_id} keeps backups for 0 days, which turns them off"
            yield Problem(database, path, (Evidence(text, database.line_of(*path)),))


RULE = Rule(
    id="REL-021",
    title="Database without backups",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="A wrong DELETE or a broken disk can't be undone, because there is nothing to go back to. "
    "A second copy with Multi-AZ doesn't help: it repeats every mistake at once.",
    fix="Keep backups for at least 7 days. RDS can then restore to any second in that time, into "
    "a new database. Turning backups on in a running database causes a short outage, so do it at a "
    "quiet time. Backup storage up to the size of the database is free. For Redshift the setting "
    "is called AutomatedSnapshotRetentionPeriod.",
    example="""
BackupRetentionPeriod: 7
""",
    docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.BackupRetention.html",
    check=check,
)
