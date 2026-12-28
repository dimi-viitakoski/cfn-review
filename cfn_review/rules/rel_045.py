"""REL-045: a load balancer whose own security groups block the port it listens on.

Only when all its security groups are in the template. Any rule that opens the port is enough,
whoever it lets in.
"""

from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.ingress import ingress_rules, reaches_tcp_port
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
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    as_int,
    negate,
    target_of,
    to_text,
)
from cfn_review.reach import groups_in_template
from cfn_review.uses import is_passed_on

Path = tuple[str | int, ...]
BALANCERS = "AWS::ElasticLoadBalancingV2::LoadBalancer"
CLASSIC = "AWS::ElasticLoadBalancing::LoadBalancer"


class Entrance(NamedTuple):
    """One port that a load balancer listens on."""

    balancer: Resource
    listener: Resource
    path: Path
    port: Any


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    entrances = list(_entrances(architecture))
    for entrance in entrances:
        balancer, listener = entrance.balancer, entrance.listener
        groups = groups_in_template(architecture, balancer.get("SecurityGroups"))
        if not groups:
            continue
        exist = [balancer.exists, listener.exists]
        answer = all_of([*exist, negate(_is_open(architecture, groups, entrance.port))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(listener, entrance.path, answer)
        elif answer:
            others = [
                all_of([other.listener.exists, _is_open(architecture, groups, other.port)])
                for other in entrances
                if other.balancer is balancer and other is not entrance
            ]
            port, name = to_text(entrance.port), " and ".join(groups)
            steps = (
                Evidence(
                    f"{balancer.logical_id} listens on port {port}",
                    listener.line_of(*entrance.path),
                ),
                Evidence(
                    f"no rule of {name} lets anyone in on that port",
                    architecture.resources[groups[0]].line_of("SecurityGroupIngress"),
                ),
            )
            another_way = any_of(others) is not False
            yield Problem(listener, entrance.path, steps, Severity.MEDIUM if another_way else None)


def _entrances(architecture: Architecture) -> Iterator[Entrance]:
    for listener in architecture.of_type("AWS::ElasticLoadBalancingV2::Listener"):
        balancer = architecture.resources.get(target_of(listener.get("LoadBalancerArn")) or "")
        udp = "UDP" in (to_text(listener.get("Protocol")) or "")
        if balancer is not None and balancer.type == BALANCERS and not udp:
            yield Entrance(balancer, listener, ("Port",), listener.get("Port"))
    for balancer in architecture.of_type(CLASSIC):
        listeners = balancer.get("Listeners")
        for number in range(len(listeners) if isinstance(listeners, Seq) else 0):
            path: Path = ("Listeners", number, "LoadBalancerPort")
            yield Entrance(balancer, balancer, path, balancer.get(*path))


def _is_open(architecture: Architecture, groups: tuple[str, ...], port: Any) -> Answer:
    number = as_int(port)
    if isinstance(number, Unknown):
        return number
    answers: list[Answer] = []
    for rule in ingress_rules(architecture):
        if rule.group_id is None and isinstance(rule.resource.get("GroupId"), Unknown):
            answers.append(Unknown("which security group a rule belongs to is not known"))
        elif rule.group_id in groups:
            entry = rule.entry
            opened = entry if isinstance(entry, Unknown) else reaches_tcp_port(entry, number)
            answers.append(all_of([rule.resource.exists, opened]))
    for group in groups:
        if architecture.resources[group].get("SecurityGroupIngress") is not ABSENT:
            continue
        if is_passed_on(architecture, group):
            answers.append(Unknown(f"something outside the template may add a rule to {group}"))
    return any_of(answers)


RULE = Rule(
    id="REL-045",
    title="Load balancer blocked by its own security group",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Nobody can connect: the security group drops the traffic before the load balancer "
    "sees it. Visitors wait until their browser gives up. The health checks of the targets "
    "still pass, so everything looks healthy.",
    fix="Open the port that the listener uses in the security group of the load balancer,"
    " or change the listener to the port that is open. For visitors from the internet"
    " that is usually 443 with a certificate, and 80 only to switch to HTTPS. A "
    "changed rule works at once, and changing the port of a listener stops nothing "
    "else.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 443
    ToPort: 443
    CidrIp: 0.0.0.0/0
""",
    docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/"
    "load-balancer-update-security-groups.html",
    check=check,
)
