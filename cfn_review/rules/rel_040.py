"""REL-040: two parts that should talk to each other, but whose security groups don't let them.

A function, container, server or proxy is given the address of a database, a cache, a search domain
or shared files. Both sides are looked at: may the first one get out, and does the second one let
it in? Only when all security groups are in the template.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    as_bool,
    negate,
    target_of,
)
from cfn_review.reach import lets_in, lets_out, links


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for link in links(architecture):
        here = [link.client.exists, link.server.exists]
        client, server = link.client, link.server
        connects = Evidence(
            f"{client.logical_id} connects to {server.logical_id} on port {link.port}",
            client.line_of(*link.path),
        )
        if link.client_groups is None:
            answer = all_of([*here, _is_private(server)])
            text = f"{client.logical_id} runs outside the VPC, and {server.logical_id} is inside"
            path = ("VpcConfig",)
            steps = (connects, Evidence(text, client.line))
            if isinstance(answer, Unknown):
                yield CouldNotCheck(client, path, answer)
            elif answer:
                yield Problem(client, path, steps)
            continue
        for side, group_id, name, answer in (
            (
                "lets out",
                link.client_groups[0],
                "SecurityGroupEgress",
                lets_out(architecture, link),
            ),
            ("lets in", link.server_groups[0], "SecurityGroupIngress", lets_in(architecture, link)),
        ):
            group = architecture.resources[group_id]
            blocked = all_of([*here, group.exists, negate(answer)])
            if isinstance(blocked, Unknown):
                yield CouldNotCheck(group, (name,), blocked)
            elif blocked:
                who = ", ".join(link.client_groups)
                other = f"to {link.server_groups[0]}" if side == "lets out" else f"from {who}"
                text = f"{group_id} {side} nothing {other} on that port"
                yield Problem(group, (name,), (connects, Evidence(text, group.line_of(name))))


def _is_private(server: Resource) -> Answer:
    """Caches, proxies and file systems never have a public address. A database says so, or it has
    a subnet group of its own: then it's private by default."""
    if server.type != "AWS::RDS::DBInstance":
        return not server.type.startswith("AWS::RDS::DBCluster")
    public = server.get("PubliclyAccessible")
    if public is not ABSENT:
        return negate(as_bool(public))
    group = target_of(server.get("DBSubnetGroupName"))
    return group is not None


RULE = Rule(
    id="REL-040",
    title="Security groups that block a needed connection",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The connection is never made: the client waits until it gives up, and there is no "
    "error that names the security group. Each group on its own looks fine.",
    fix="Let the database's group in from the group of what really connects: with RDS Proxy "
    "that is the proxy, not the function. When a group lists its outgoing rules, it needs one "
    "for this port too. Answers need no rule. Changes work at once and stop nothing that runs.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 3306
    ToPort: 3306
    SourceSecurityGroupId: !GetAtt ProxyGroup.GroupId
""",
    docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-proxy-creating.html",
    check=check,
)
