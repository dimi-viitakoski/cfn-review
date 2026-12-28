"""SEC-001: a port for a database, files or search that anyone on the internet may use.

The open port alone is high. It's critical when the template also shows a publicly accessible
database behind it, listening on that port.
"""

from collections.abc import Iterator

from cfn_review.ingress import (
    Ingress,
    from_everyone,
    ingress_rules,
    open_sources,
    reaches_every_port,
    reaches_tcp_port,
)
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
    as_int,
    target_of,
)
from cfn_review.reach import port_of

PORTS = (445, 1433, 1521, 2049, 3306, 5432, 5439, 5601, 6379, 9092, 9200, 9300, 11211, 27017)
"""Databases, caches, Kafka (9092), search (5601, 9200, 9300) and shared files (445, 2049).
SSH, RDP and HTTP are left to checkov."""
REDSHIFT = "AWS::Redshift::Cluster"


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for rule in ingress_rules(architecture):
        yield from _check_rule(architecture, rule)


def _check_rule(architecture: Architecture, rule: Ingress) -> Iterator[Problem | CouldNotCheck]:
    entry = rule.entry
    if isinstance(entry, Unknown):
        yield CouldNotCheck(rule.resource, rule.path, entry)
        return
    everyone = from_everyone(entry)
    answers = {port: all_of([everyone, reaches_tcp_port(entry, port)]) for port in PORTS}
    ports = [port for port, answer in answers.items() if answer is True]
    unknown = [answer for answer in answers.values() if isinstance(answer, Unknown)]
    if ports:
        severity, databases = _databases_behind(architecture, rule.group_id, ports)
        if severity is not Severity.CRITICAL and reaches_every_port(entry) is True:
            return  # SEC-002 reports it; here it would be the same problem twice
        opening = Evidence(_opening_text(entry, ports), rule.line)
        yield Problem(rule.resource, rule.path, (opening, *databases), severity)
    elif unknown:
        yield CouldNotCheck(rule.resource, rule.path, unknown[0])


def _opening_text(entry: Map, ports: list[int]) -> str:
    numbers = ", ".join(map(str, ports))
    subject = f"port {numbers} accepts" if len(ports) == 1 else f"ports {numbers} accept"
    return f"{subject} traffic from {open_sources(entry)}"


# --- is a database behind it? -------------------------------------------------------------


def _databases_behind(
    architecture: Architecture, group_id: str | None, ports: list[int]
) -> tuple[Severity, list[Evidence]]:
    severity = Severity.HIGH
    evidence: list[Evidence] = []
    if group_id is None:
        return severity, evidence
    for database in architecture.of_type("AWS::RDS::DBInstance", REDSHIFT):
        exposed, steps = _exposure(architecture, database, group_id, ports)
        evidence += steps
        if exposed:
            severity = Severity.CRITICAL
    return severity, evidence


def _exposure(
    architecture: Architecture, database: Resource, group_id: str, ports: list[int]
) -> tuple[bool, list[Evidence]]:
    """Whether the database is shown to be reachable, with the steps that show it."""
    owner, name = _network_owner(architecture, database)
    groups = owner.get(name)
    links = [target_of(item) for item in groups] if isinstance(groups, Seq) else []
    port = _port(owner)
    port_known = not isinstance(port, Unknown)
    if group_id not in links or (port_known and port not in ports):
        return False, []
    who = database.logical_id
    line = owner.line_of(name, links.index(group_id))
    public, public_step = _public(database)
    steps = [Evidence(f"{who} uses this security group", line), public_step]
    if isinstance(port, Unknown):
        steps.append(Evidence(f"the port of {who} is not known: {port.reason}", owner.line))
    if isinstance(database.exists, Unknown):
        reason = database.exists.reason
        steps.append(Evidence(f"{who} may not be created: {reason}", database.line))
    return public and port_known and database.exists is True, steps


def _network_owner(architecture: Architecture, database: Resource) -> tuple[Resource, str]:
    """In Aurora the cluster holds the security groups and the port, not the instance."""
    if database.type == REDSHIFT:
        return database, "VpcSecurityGroupIds"
    cluster = architecture.resources.get(target_of(database.get("DBClusterIdentifier")) or "")
    if cluster is not None:
        return cluster, "VpcSecurityGroupIds"
    return database, "VPCSecurityGroups"


def _port(owner: Resource) -> int | Unknown:
    port = owner.get("Port")
    if port is not ABSENT:
        return as_int(port)
    default = port_of(owner)
    return default or Unknown("it is not set, and the default depends on the engine")


def _public(database: Resource) -> tuple[bool, Evidence]:
    who = database.logical_id
    value = database.get("PubliclyAccessible")
    line = database.line_of("PubliclyAccessible")
    if value is ABSENT:
        text = f"{who} doesn't set PubliclyAccessible, so the default for its network applies"
        return False, Evidence(text, line)
    public = as_bool(value)
    if isinstance(public, Unknown):
        text = f"it is not known whether {who} is publicly accessible: {public.reason}"
        return False, Evidence(text, line)
    return public, Evidence(f"{who} is {'' if public else 'not '}publicly accessible", line)


RULE = Rule(
    id="SEC-001",
    title="Database or file port open to the internet",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="Anyone on the internet can try to log in to anything that uses this security "
    "group and has a public address. Then a single weak or leaked password is enough "
    "to reach the data. Shared files often ask for no password at all.",
    fix="Allow only the security group of the application that needs it. "
    "CloudFormation removes the old rule before it adds the new one, so connections may be "
    "interrupted briefly, and anything that connects from elsewhere stops working.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 3306
    ToPort: 3306
    SourceSecurityGroupId: !GetAtt AppSecurityGroup.GroupId
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19",
    check=check,
)
