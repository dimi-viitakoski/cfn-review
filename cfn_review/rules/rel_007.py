"""REL-007: a load balancer that its own servers don't let in.

Follows listener → target group → servers → their security groups. Network Load Balancers are left
out: they can pass on the visitor's address, so other sources count there.
"""

import ipaddress
from collections.abc import Iterator
from typing import Any

from cfn_review.ingress import (
    Ingress,
    from_everyone,
    ingress_rules,
    reaches_every_port,
    reaches_tcp_port,
)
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
    as_int,
    target_of,
    to_text,
)
from cfn_review.uses import is_passed_on
from cfn_review.workers import (
    Connection,
    connections,
    find_workers,
    group_of,
    is_application,
)

SELDOM_KNOWN = ("SourceSecurityGroupName", "SourcePrefixListId")


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    rules = list(ingress_rules(architecture))
    seen: set[tuple[str, str]] = set()
    for link in connections(architecture, find_workers(architecture)):
        if is_application(link.balancer) is not True:
            continue
        for name, port in _ports(link):
            answer = _lets_in(architecture, rules, link, port)
            place = (link.target_group.logical_id, name)
            if answer is True or place in seen:
                continue
            seen.add(place)
            if isinstance(answer, Unknown):
                yield CouldNotCheck(link.target_group, (name,), answer)
            else:
                yield Problem(link.target_group, (name,), _evidence(architecture, link, name, port))


def _ports(link: Connection) -> Iterator[tuple[str, int | Unknown]]:
    """The port for visitors, and the one for health checks when that is another."""
    yield "Port", as_int(link.port)
    health = link.target_group.get("HealthCheckPort")
    if health is not ABSENT and to_text(health) != "traffic-port":
        yield "HealthCheckPort", as_int(health)


def _lets_in(
    architecture: Architecture, rules: list[Ingress], link: Connection, port: int | Unknown
) -> Answer:
    answers: list[Answer] = [group for group in link.worker.groups if isinstance(group, Unknown)]
    balancer_groups = _balancer_groups(architecture, link.balancer)
    for rule in rules:
        if rule.group_id in link.worker.groups:
            answers.append(_rule_lets_in(architecture, rule, link.balancer, balancer_groups, port))
        elif rule.group_id is None and isinstance(rule.resource.get("GroupId"), Unknown):
            answers.append(Unknown(f"{rule.resource.logical_id} may belong to its security group"))
    for group in link.worker.groups:
        if isinstance(group, str) and is_passed_on(architecture, group):
            answers.append(Unknown(f"another stack may add rules to {group}"))
    if architecture.generated:
        answers.append(Unknown("some resources are generated at deploy time"))
    return any_of(answers)


def _balancer_groups(architecture: Architecture, balancer: Resource) -> list[str | Unknown]:
    groups = balancer.get("SecurityGroups")
    if isinstance(groups, Seq):
        return [group_of(architecture, item) for item in groups]
    return [groups if isinstance(groups, Unknown) else Unknown("it uses the default group")]


def _rule_lets_in(
    architecture: Architecture,
    rule: Ingress,
    balancer: Resource,
    balancer_groups: list[str | Unknown],
    port: int | Unknown,
) -> Answer:
    entry = rule.entry
    if isinstance(entry, Unknown):
        return entry
    reaches: Answer
    if isinstance(port, Unknown):
        reaches = True if reaches_every_port(entry) is True else port
    else:
        reaches = reaches_tcp_port(entry, port)
    return all_of(
        [
            rule.resource.exists,
            reaches,
            _comes_from(architecture, entry, balancer, balancer_groups),
        ]
    )


def _comes_from(
    architecture: Architecture,
    entry: Map,
    balancer: Resource,
    balancer_groups: list[str | Unknown],
) -> Answer:
    source = entry.get("SourceSecurityGroupId", ABSENT)
    if source is not ABSENT:
        if isinstance(source, Unknown):
            return source
        unknown = [group for group in balancer_groups if isinstance(group, Unknown)]
        return target_of(source) in balancer_groups or (unknown[0] if unknown else False)
    if any(name in entry for name in SELDOM_KNOWN):
        return Unknown("which addresses it allows is not known")
    everyone = from_everyone(entry)
    return everyone if everyone is not False else _covers_balancer(architecture, entry, balancer)


def _covers_balancer(architecture: Architecture, entry: Map, balancer: Resource) -> Answer:
    """Whether the address range includes a subnet of the load balancer."""
    allowed = _range(entry.get("CidrIp", ABSENT))
    if isinstance(allowed, Unknown):
        return allowed
    answers: list[Answer] = []
    subnets = balancer.get("Subnets")
    for item in subnets if isinstance(subnets, Seq) else [Unknown("its subnets are not known")]:
        subnet = architecture.resources.get(target_of(item) or "")
        own = _range(subnet.get("CidrBlock")) if subnet else Unknown("its subnets are not known")
        answers.append(own if isinstance(own, Unknown) else own.overlaps(allowed))
    return any_of(answers)


def _range(value: Any) -> ipaddress.IPv4Network | Unknown:
    if isinstance(value, Unknown):
        return value
    try:
        return ipaddress.IPv4Network(to_text(value) or "", strict=False)
    except ValueError:
        return Unknown("an address range is not readable")


def _evidence(
    architecture: Architecture, link: Connection, name: str, port: int | Unknown
) -> tuple[Evidence, ...]:
    balancer, worker = link.balancer.logical_id, link.worker.resource
    what = "sends visitors to" if name == "Port" else "checks the health of"
    steps = [
        Evidence(
            f"{balancer} {what} {worker.logical_id} on port {port}",
            link.target_group.line_of(name),
        )
    ]
    for group in link.worker.groups:
        if isinstance(group, str):
            text = (
                f"{group}, a security group of {worker.logical_id}, doesn't let {balancer} in there"
            )
            steps.append(Evidence(text, architecture.resources[group].line))
    return tuple(steps)


RULE = Rule(
    id="REL-007",
    title="Load balancer can't reach its servers",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The deployment looks fine, but visitors only get an error. The load balancer knocks on a "
    "port that the servers keep closed for it, so it counts all of them as broken.",
    fix="Add a rule to the security group of the servers that allows this port from the security "
    "group of the load balancer. The health check may use a port of its own, which must be open "
    "too. Adding a rule interrupts nothing.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 8080
    ToPort: 8080
    SourceSecurityGroupId: !GetAtt BalancerGroup.GroupId
""",
    docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/"
    "load-balancer-update-security-groups.html",
    check=check,
)
