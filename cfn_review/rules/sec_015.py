"""SEC-015: a database port that is open to the whole VPC.

Low: from outside nobody gets in. SEC-001 looks at that.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.ingress import Ingress, ingress_rules, reaches_every_port, reaches_tcp_port
from cfn_review.model import (
    ABSENT,
    Answer,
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
    any_of,
    target_of,
    to_text,
)

GROUPS = {
    "AWS::RDS::DBInstance": "VPCSecurityGroups",
    "AWS::RDS::DBCluster": "VpcSecurityGroupIds",
    "AWS::Redshift::Cluster": "VpcSecurityGroupIds",
    "AWS::ElastiCache::ReplicationGroup": "SecurityGroupIds",
}
PORTS = (1433, 1521, 3306, 5432, 5439, 6379)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    databases: dict[str | None, Resource] = {}
    for database in architecture.of_type(*GROUPS):
        listed = database.get(GROUPS[database.type])
        for group in listed if isinstance(listed, Seq) else ():
            databases.setdefault(target_of(group), database)
    for rule in ingress_rules(architecture):
        owner = databases.get(rule.group_id)
        if owner is None or rule.group_id is None or not isinstance(rule.entry, Map):
            continue
        source = rule.entry.get("CidrIp", ABSENT)
        if source is ABSENT or not _is_whole_vpc(architecture, source):
            continue
        answer = all_of([rule.resource.exists, owner.exists, _is_for_databases(rule)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(rule.resource, rule.path, answer)
        elif answer:
            steps = (
                Evidence(f"{rule.group_id} lets the whole VPC in", rule.line),
                Evidence(f"{owner.logical_id} uses {rule.group_id}", _line(owner)),
            )
            yield Problem(rule.resource, rule.path, steps)


def _is_whole_vpc(architecture: Architecture, source: Any) -> bool:
    text = to_text(source)
    for vpc in architecture.of_type("AWS::EC2::VPC"):
        if target_of(source) == vpc.logical_id:
            return True
        if text is not None and text == to_text(vpc.get("CidrBlock")):
            return True
    return False


def _is_for_databases(rule: Ingress) -> Answer:
    if not isinstance(rule.entry, Map):
        return False
    return any_of(
        [reaches_every_port(rule.entry), *(reaches_tcp_port(rule.entry, port) for port in PORTS)]
    )


def _line(database: Resource) -> int:
    return database.line_of(GROUPS[database.type])


RULE = Rule(
    id="SEC-015",
    title="Database open to the whole network",
    pillar=Pillar.SECURITY,
    severity=Severity.LOW,
    why="Every server, container and function in the VPC can reach the database, even "
    "those that have nothing to do with it. If somebody breaks into one of them, the "
    "database is the next step.",
    fix="Allow only the security group of the application, instead of an address range. "
    "The database keeps running, but anything else that connects today is cut off, so"
    " first check who does.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 5432
    ToPort: 5432
    SourceSecurityGroupId: !GetAtt AppGroup.GroupId
""",
    docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.RDSSecurityGroups.html",
    check=check,
)
