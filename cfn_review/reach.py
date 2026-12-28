"""Who connects to a database, a cache or shared files, and whether the security groups let them."""

import ipaddress
import re
from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.ingress import ingress_rules, reaches_tcp_port
from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    AttributeRef,
    Map,
    Resource,
    ResourceRef,
    Seq,
    Unknown,
    all_of,
    any_of,
    known_int,
    target_of,
    to_text,
)
from cfn_review.uses import mentions, written_names
from cfn_review.workers import find_workers

Path = tuple[str | int, ...]
GROUP = "AWS::EC2::SecurityGroup"
GROUPS_AT: dict[str, Path] = {
    "AWS::RDS::DBInstance": ("VPCSecurityGroups",),
    "AWS::RDS::DBCluster": ("VpcSecurityGroupIds",),
    "AWS::RDS::DBProxy": ("VpcSecurityGroupIds",),
    "AWS::DocDB::DBCluster": ("VpcSecurityGroupIds",),
    "AWS::Neptune::DBCluster": ("VpcSecurityGroupIds",),
    "AWS::Redshift::Cluster": ("VpcSecurityGroupIds",),
    "AWS::ElastiCache::CacheCluster": ("VpcSecurityGroupIds",),
    "AWS::ElastiCache::ReplicationGroup": ("SecurityGroupIds",),
    "AWS::OpenSearchService::Domain": ("VPCOptions", "SecurityGroupIds"),
    "AWS::EFS::MountTarget": ("SecurityGroups",),
}
"""What waits for connections inside a VPC, and where its security groups are."""
FIXED_PORT = {
    "AWS::DocDB::DBCluster": 27017,
    "AWS::Neptune::DBCluster": 8182,
    "AWS::Redshift::Cluster": 5439,
    "AWS::ElastiCache::ReplicationGroup": 6379,
    "AWS::OpenSearchService::Domain": 443,
    "AWS::EFS::MountTarget": 2049,
}
"""The port when none is set. For the others it depends on the engine."""
ENGINES = (
    ("aurora-mysql", 3306),
    ("aurora-postgresql", 5432),
    ("mysql", 3306),
    ("mariadb", 3306),
    ("postgres", 5432),
    ("oracle", 1521),
    ("sqlserver", 1433),
    ("redis", 6379),
    ("valkey", 6379),
    ("memcached", 11211),
)


ENDPOINT = re.compile(r"^([\w/-]+)\.\w*endpoint", re.IGNORECASE)
IN_TEXT = re.compile(r"\$\{([\w/-]+)\.\w*endpoint", re.IGNORECASE)


class Link(NamedTuple):
    """One thing that connects to another."""

    client: Resource
    path: Path
    """Where the client is told the address."""
    client_groups: tuple[str, ...] | None
    """None when it runs outside the VPC."""
    server: Resource
    server_groups: tuple[str, ...]
    port: int


def links(architecture: Architecture) -> Iterator[Link]:
    """Only those whose security groups are all in the template."""
    seen = set()
    for client, path, value, groups in _clients(architecture):
        for server in _servers_in(architecture, client, path, value):
            theirs = _known(architecture, _owner(architecture, server))
            port = port_of(_owner(architecture, server))
            pair = (client.logical_id, server.logical_id)
            if theirs and port is not None and groups != () and pair not in seen:
                seen.add(pair)
                yield Link(client, path, groups, server, theirs, port)


def _clients(
    architecture: Architecture,
) -> Iterator[tuple[Resource, Path, Any, tuple[str, ...] | None]]:
    """What connects, where it's told the address, the value there, and its security groups.
    Its groups are empty when they aren't all known."""
    for function in architecture.of_type("AWS::Lambda::Function"):
        groups = function.get("VpcConfig", "SecurityGroupIds")
        own = (
            None
            if function.get("VpcConfig") is ABSENT
            else groups_in_template(architecture, groups)
        )
        yield from _values(function, ("Environment", "Variables"), own)
        yield from _values(function, ("FileSystemConfigs",), own)
    for worker in find_workers(architecture).values():
        own = groups_in_template(architecture, worker.groups)
        task = worker.resource
        if task.type == "AWS::ECS::Service":
            task = architecture.resources.get(target_of(task.get("TaskDefinition")) or "", task)
            yield from _values(task, ("Volumes",), own)
            containers = task.get("ContainerDefinitions")
            for number in range(len(containers) if isinstance(containers, Seq) else 0):
                yield from _values(task, ("ContainerDefinitions", number, "Environment"), own)
        else:
            path: Path = (*worker.start, "UserData")
            yield worker.settings, path, worker.settings.get(*path), own
    for part in architecture.of_type("AWS::RDS::DBProxyTargetGroup"):
        proxy = architecture.resources.get(target_of(part.get("DBProxyName")) or "")
        if proxy is not None:
            own = groups_in_template(architecture, proxy.get("VpcSecurityGroupIds"))
            for name in ("DBClusterIdentifiers", "DBInstanceIdentifiers"):
                yield proxy, (), part.get(name), own


def _values(
    resource: Resource, path: Path, groups: tuple[str, ...] | None
) -> Iterator[tuple[Resource, Path, Any, tuple[str, ...] | None]]:
    values = resource.get(*path)
    if isinstance(values, Map):
        for key, value in values.items():
            yield resource, (*path, key), value, groups
    elif isinstance(values, Seq):
        for number, value in enumerate(values):
            yield resource, (*path, number), value, groups


def _servers_in(
    architecture: Architecture, client: Resource, path: Path, value: Any
) -> Iterator[Resource]:
    """What a value gives the address of. The name, ARN or secret of a database isn't an address:
    who has only those may work through the Data API, which needs no connection."""
    names, addresses = list(mentions(value)), set()
    if isinstance(value, AttributeRef):
        addresses = set(names) if "endpoint" in value.attribute.lower() else set()
    elif not path:
        addresses = set(names)  # the databases behind a proxy
    elif not isinstance(value, ResourceRef):
        script = _as_written(architecture, client).get(*path)
        names += written_names(script)
        addresses = {*_endpoints(script), *_linked_endpoints(value)}
    for name in dict.fromkeys(names):
        found = architecture.resources.get(name)
        if found is not None and found.type == "AWS::EFS::AccessPoint":
            found = architecture.resources.get(target_of(found.get("FileSystemId")) or "")
        if found is None:
            continue
        if found.type == "AWS::EFS::FileSystem":
            for mount in architecture.of_type("AWS::EFS::MountTarget"):
                if target_of(mount.get("FileSystemId")) == found.logical_id:
                    yield mount
                    break
        elif found.type in GROUPS_AT and name in addresses:
            yield found


def _as_written(architecture: Architecture, client: Resource) -> Resource:
    same = (item for item in architecture.written if item.logical_id == client.logical_id)
    return next((item for item in same if item.type != "Output"), client)


def _linked_endpoints(value: Any) -> Iterator[str]:
    """The same for a value with its functions resolved, so also from another stack."""
    if isinstance(value, AttributeRef) and "endpoint" in value.attribute.lower():
        yield value.logical_id
    elif isinstance(value, Unknown):
        for part in value.parts:
            yield from _linked_endpoints(part)
    elif isinstance(value, (Map, Seq)):  # a variable of a container has a name and a value
        for item in value.values() if isinstance(value, Map) else value:
            yield from _linked_endpoints(item)


def _endpoints(script: Any) -> Iterator[str]:
    """The resources whose endpoint is asked for, with GetAtt or inside a text."""
    if isinstance(script, Map):
        for key, value in script.items():
            if key == "Fn::GetAtt":
                parts = value if isinstance(value, Seq) else [value]
                yield from ENDPOINT.findall(".".join(to_text(part) or "" for part in parts))
            else:
                yield from _endpoints(value)
    elif isinstance(script, Seq):
        for value in script:
            yield from _endpoints(value)
    else:
        yield from IN_TEXT.findall(to_text(script) or "")


def _owner(architecture: Architecture, server: Resource) -> Resource:
    """In Aurora the cluster holds the security groups and the port, not the instance."""
    return architecture.resources.get(target_of(server.get("DBClusterIdentifier")) or "", server)


def _known(architecture: Architecture, server: Resource) -> tuple[str, ...]:
    return groups_in_template(architecture, server.get(*GROUPS_AT.get(server.type, ("",))))


def groups_in_template(architecture: Architecture, groups: Any) -> tuple[str, ...]:
    """The groups, or nothing when one of them isn't in the template."""
    found = []
    for item in groups if isinstance(groups, (Seq, tuple)) else ():
        name = item if isinstance(item, str) else target_of(item)
        group = architecture.resources.get(name or "")
        if group is None or group.type != GROUP:
            return ()
        found.append(group.logical_id)
    return tuple(found)


def port_of(server: Resource) -> int | None:
    port = server.get("Port")
    if port is not ABSENT:
        return known_int(port)
    if server.type in FIXED_PORT:
        return FIXED_PORT[server.type]
    engine = to_text(server.get("Engine")) or to_text(server.get("EngineFamily")) or ""
    return next((port for name, port in ENGINES if engine.lower().startswith(name)), None)


# --- the rules on both sides ----------------------------------------------------------------


def lets_in(architecture: Architecture, link: Link) -> Answer:
    answers: list[Answer] = []
    for rule in ingress_rules(architecture):
        if rule.group_id is None and isinstance(rule.resource.get("GroupId"), Unknown):
            answers.append(Unknown("which security group a rule belongs to is not known"))
        elif rule.group_id in link.server_groups:
            peers = link.client_groups or ()
            answers.append(_fits(rule.entry, "SourceSecurityGroupId", peers, link.port))
    return any_of(answers)


def lets_out(architecture: Architecture, link: Link) -> Answer:
    """A group without rules for outgoing traffic lets everything out."""
    answers: list[Answer] = []
    for name in link.client_groups or ():
        entries = architecture.resources[name].get("SecurityGroupEgress")
        if not isinstance(entries, Seq):
            return entries if isinstance(entries, Unknown) else True
        for entry in entries:
            answers.append(
                _fits(entry, "DestinationSecurityGroupId", link.server_groups, link.port)
            )
    for rule in architecture.of_type("AWS::EC2::SecurityGroupEgress"):
        if target_of(rule.get("GroupId")) in (link.client_groups or ()):
            peers = link.server_groups
            answers.append(_fits(rule.properties, "DestinationSecurityGroupId", peers, link.port))
    return any_of(answers)


def _fits(entry: Any, peer: str, groups: tuple[str, ...], port: int) -> Answer:
    if isinstance(entry, Unknown):
        return entry
    if not isinstance(entry, Map):
        return False
    reaches = reaches_tcp_port(entry, port)
    if reaches is False:
        return False
    if not any(name in entry for name in (peer, "CidrIp", "CidrIpv6")):
        return all_of([reaches, Unknown("a rule names its other side in another way")])
    other = entry.get(peer, ABSENT)
    who: list[Answer] = [_is_inside(entry.get("CidrIp", ABSENT))]
    if isinstance(other, Unknown):
        who.append(other)
    elif other is not ABSENT:
        named = target_of(other)
        who.append(named in groups)
    return all_of([reaches, any_of(who)])


def _is_inside(address: Any) -> Answer:
    """Whether a range may include something in the VPC. A single public address doesn't."""
    if address is ABSENT:
        return False
    if isinstance(address, Unknown) or target_of(address):
        return True if target_of(address) else address
    try:
        network = ipaddress.ip_network(to_text(address) or "", strict=False)
    except ValueError:
        return Unknown("an address range is not readable")
    return network.prefixlen == 0 or network.is_private
