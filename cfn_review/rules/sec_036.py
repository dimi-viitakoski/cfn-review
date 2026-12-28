"""SEC-036: servers or containers that visitors can reach without the load balancer.

Only Application Load Balancers: others can pass on the address of the visitor, so the servers have
to let everyone in. A rule that opens every port is left to SEC-002.
"""

from collections.abc import Iterator

from cfn_review.ingress import (
    from_everyone,
    ingress_rules,
    open_sources,
    reaches_every_port,
    reaches_tcp_port,
)
from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
    as_int,
    negate,
)
from cfn_review.network import build_network
from cfn_review.workers import (
    connections,
    find_workers,
    has_public_address,
    is_application,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    seen: set[tuple[str, int]] = set()
    for link in connections(architecture, find_workers(architecture)):
        port = as_int(link.port)
        if is_application(link.balancer) is not True or isinstance(port, Unknown):
            continue
        for rule in ingress_rules(architecture):
            entry, place = rule.entry, (rule.resource.logical_id, rule.line)
            if rule.group_id not in link.worker.groups or place in seen:
                continue
            if isinstance(entry, Unknown):
                continue  # SEC-002 says so already
            open_here = [from_everyone(entry), reaches_tcp_port(entry, port)]
            answer = all_of([rule.resource.exists, *open_here, negate(reaches_every_port(entry))])
            if answer is False:
                continue
            seen.add(place)
            if isinstance(answer, Unknown):
                yield CouldNotCheck(rule.resource, rule.path, answer)
                continue
            name = link.worker.resource.logical_id
            public = has_public_address(architecture, network, link.worker) is True
            steps = (
                Evidence(f"port {port} accepts traffic from {open_sources(entry)}", rule.line),
                Evidence(
                    f"{name} uses this security group"
                    + (" and has a public address" if public else ""),
                    link.worker.resource.line,
                ),
                Evidence(
                    f"its visitors come through {link.balancer.logical_id}", link.balancer.line
                ),
            )
            yield Problem(rule.resource, rule.path, steps, Severity.MEDIUM if public else None)


RULE = Rule(
    id="SEC-036",
    title="Servers reachable without the load balancer",
    pillar=Pillar.SECURITY,
    severity=Severity.LOW,
    why="Everything that can reach the servers can skip the load balancer, and with it "
    "HTTPS, its access log and a web firewall. If the servers have a public address, "
    "that means the whole internet. If not, it means everything else in the network, "
    "such as a server that somebody broke into.",
    fix="Allow only the security group of the load balancer as the source. If the servers and "
    "the load balancer share one group, give the servers a group of their own first. Then the "
    "change interrupts nothing. Health checks come from the load balancer too, so they keep "
    "working.",
    example="""
SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 8080
    ToPort: 8080
    SourceSecurityGroupId: !Ref BalancerGroup
""",
    docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/"
    "load-balancer-update-security-groups.html",
    check=check,
)
