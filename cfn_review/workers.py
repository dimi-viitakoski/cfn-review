"""What runs your code: servers, groups of servers and ECS services. Shared by the rules that ask
where it runs, who can reach it and whether it can reach the internet.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    Evidence,
    Map,
    Resource,
    Seq,
    Unknown,
    any_of,
    as_bool,
    negate,
    target_of,
    to_text,
)
from cfn_review.network import Network, Via

Path = tuple[str | int, ...]
GROUP = "AWS::EC2::SecurityGroup"


@dataclass(frozen=True)
class Worker:
    resource: Resource
    """What a reader knows it by, such as the Auto Scaling group."""
    settings: Resource
    """Where the details are written, such as its launch template."""
    start: Path
    """Where in the settings they begin."""
    groups: tuple[str | Unknown, ...]
    """Its security groups: a logical id, or why that isn't known."""
    subnets: tuple[Any, ...]
    """As written. Empty when it runs in the default network."""
    address: Answer | None
    """Whether it gets a public address. None: its subnet decides."""
    role: Any
    """What gives it permissions: a role, or a profile that holds one."""


def find_workers(architecture: Architecture) -> dict[str, Worker]:
    """By logical id. Without those whose settings are not in the template."""
    found: dict[str, Worker] = {}
    for server in architecture.of_type("AWS::EC2::Instance"):
        found[server.logical_id] = _server(architecture, server)
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        if (settings := _launch_settings(architecture, group)) is not None:
            found[group.logical_id] = _group(architecture, group, *settings)
    for service in architecture.of_type("AWS::ECS::Service"):
        found[service.logical_id] = _service(architecture, service)
    return found


def _server(architecture: Architecture, server: Resource) -> Worker:
    card: Path = ("NetworkInterfaces", 0)
    has_card = server.get(*card) is not ABSENT
    groups = server.get(*card, "GroupSet") if has_card else server.get("SecurityGroupIds")
    subnet = server.get(*card, "SubnetId") if has_card else server.get("SubnetId")
    return Worker(
        server,
        server,
        (),
        _groups(architecture, groups),
        () if subnet is ABSENT else (subnet,),
        _address(server.get(*card, "AssociatePublicIpAddress")),
        server.get("IamInstanceProfile"),
    )


def _group(architecture: Architecture, group: Resource, settings: Resource, start: Path) -> Worker:
    if settings.type == "AWS::EC2::LaunchTemplate":
        card: Path = (*start, "NetworkInterfaces", 0)
        groups = settings.get(*card, "Groups")
        if groups is ABSENT:
            groups = settings.get(*start, "SecurityGroupIds")
        address = settings.get(*card, "AssociatePublicIpAddress")
        role = settings.get(*start, "IamInstanceProfile", "Arn")
        if role is ABSENT:
            role = settings.get(*start, "IamInstanceProfile", "Name")
    else:
        groups = settings.get("SecurityGroups")
        address = settings.get("AssociatePublicIpAddress")
        role = settings.get("IamInstanceProfile")
    return Worker(
        group,
        settings,
        start,
        _groups(architecture, groups),
        _listed(group.get("VPCZoneIdentifier")),
        _address(address),
        role,
    )


def _launch_settings(architecture: Architecture, group: Resource) -> tuple[Resource, Path] | None:
    mixed = ("MixedInstancesPolicy", "LaunchTemplate", "LaunchTemplateSpecification")
    names: tuple[tuple[Path, Path], ...] = (
        (("LaunchTemplate", "LaunchTemplateId"), ("LaunchTemplateData",)),
        ((*mixed, "LaunchTemplateId"), ("LaunchTemplateData",)),
        (("LaunchConfigurationName",), ()),
    )
    for path, start in names:
        settings = architecture.resources.get(target_of(group.get(*path)) or "")
        if settings is not None:
            return settings, start
    return None


def _service(architecture: Architecture, service: Resource) -> Worker:
    network: Path = ("NetworkConfiguration", "AwsvpcConfiguration")
    address = service.get(*network, "AssignPublicIp")
    task = architecture.resources.get(target_of(service.get("TaskDefinition")) or "")
    return Worker(
        service,
        service,
        network,
        _groups(architecture, service.get(*network, "SecurityGroups")),
        _listed(service.get(*network, "Subnets")),
        address if isinstance(address, Unknown) else to_text(address) == "ENABLED",
        Unknown("its task definition is not in the template")
        if task is None
        else task.get("TaskRoleArn"),
    )


def _groups(architecture: Architecture, value: Any) -> tuple[str | Unknown, ...]:
    if value is ABSENT:
        return (Unknown("it uses the default security group"),)
    return tuple(group_of(architecture, item) for item in _listed(value))


def group_of(architecture: Architecture, value: Any) -> str | Unknown:
    """The logical id of a security group."""
    if isinstance(value, Unknown):
        return value
    group = architecture.resources.get(target_of(value) or "")
    if group is not None and group.type == GROUP:
        return group.logical_id
    return Unknown("a security group is not in the template")


def _listed(value: Any) -> tuple[Any, ...]:
    if isinstance(value, Seq):
        return tuple(value)
    return () if value is ABSENT else (value,)


def _address(value: Any) -> Answer | None:
    return None if value is ABSENT else as_bool(value)


# --- to and from the internet -------------------------------------------------------------


def has_public_address(architecture: Architecture, network: Network, worker: Worker) -> Answer:
    if worker.resource.type == "AWS::EC2::Instance" and _has_elastic_address(architecture, worker):
        return True
    if worker.address is not None:
        return worker.address
    return any_of(_gives_address(network, item) for item in worker.subnets)


def _gives_address(network: Network, item: Any) -> Answer:
    subnet = network.find(item)
    if isinstance(subnet, Unknown):
        return subnet
    value = subnet.resource.get("MapPublicIpOnLaunch")
    return False if value is ABSENT else as_bool(value)


def _has_elastic_address(architecture: Architecture, worker: Worker) -> bool:
    name = worker.resource.logical_id
    return any(
        target_of(address.get("InstanceId")) == name
        for address in architecture.of_type("AWS::EC2::EIP", "AWS::EC2::EIPAssociation")
    )


def way_out(architecture: Architecture, network: Network, worker: Worker, item: Any) -> Answer:
    """Whether it reaches the internet from this subnet. Any route to elsewhere counts as a yes,
    because what is behind it can't be seen.
    """
    subnet = network.find(item)
    if isinstance(subnet, Unknown):
        return subnet
    if isinstance(subnet.public, Unknown):
        return subnet.public
    if any(route.via is not Via.INTERNET for route in subnet.routes):
        return True
    if any(_table_is_unclear(architecture, r) for r in architecture.of_type("AWS::EC2::Route")):
        return Unknown("a route in the template may belong to its route table")
    if subnet.public and subnet.resource.get("Ipv6CidrBlock") is not ABSENT:
        return Unknown("it may reach the internet over IPv6")
    return subnet.public and has_public_address(architecture, network, worker)


def _table_is_unclear(architecture: Architecture, route: Resource) -> bool:
    table = route.get("RouteTableId")
    if isinstance(table, Unknown):
        return True
    target = architecture.resources.get(target_of(table) or "")
    return target is not None and target.type != "AWS::EC2::RouteTable"


def is_cut_off(architecture: Architecture, network: Network, worker: Worker) -> Answer:
    """One subnet without a way out is enough: some of the servers or tasks start there."""
    return any_of(negate(way_out(architecture, network, worker, item)) for item in worker.subnets)


def why_cut_off(architecture: Architecture, network: Network, worker: Worker) -> Iterator[Evidence]:
    for item in worker.subnets:
        subnet = network.find(item)
        if isinstance(subnet, Unknown):
            continue
        if way_out(architecture, network, worker, item) is False:
            name = subnet.resource.logical_id
            text = f"{name} has no route to a NAT gateway or an internet gateway"
            if subnet.public is True:
                text = f"{name} is public, but {worker.resource.logical_id} gets no public address"
            yield Evidence(text, subnet.resource.line)


def has_endpoint(architecture: Architecture, service: str) -> Answer:
    """Whether a VPC endpoint leads to this service, such as `s3` or `ecr.api`."""
    return any_of(
        _is_for(endpoint.get("ServiceName"), service)
        for endpoint in architecture.of_type("AWS::EC2::VPCEndpoint")
    )


def _is_for(name: Any, service: str) -> Answer:
    if isinstance(name, Unknown):
        # Usually only the region is unknown: `com.amazonaws.${AWS::Region}.s3`.
        end = name.pieces[-1] if name.pieces else ""
        return end.endswith(f".{service}") if end else name
    return (to_text(name) or "").endswith(f".{service}")


# --- behind a load balancer ---------------------------------------------------------------


@dataclass(frozen=True)
class Connection:
    """A load balancer that passes visitors to a worker."""

    balancer: Resource
    target_group: Resource
    worker: Worker
    port: Any


def is_internet_facing(balancer: Resource) -> Answer:
    """The default when nothing is written."""
    scheme = balancer.get("Scheme")
    if isinstance(scheme, Unknown):
        return scheme
    return scheme is ABSENT or to_text(scheme) == "internet-facing"


def is_application(balancer: Resource) -> Answer:
    kind = balancer.get("Type")
    if isinstance(kind, Unknown):
        return kind
    if balancer.type != "AWS::ElasticLoadBalancingV2::LoadBalancer":
        return False
    return kind is ABSENT or to_text(kind) == "application"


def connections(architecture: Architecture, workers: dict[str, Worker]) -> list[Connection]:
    """Those that the template certainly makes."""
    balancers = _balancers_of(architecture)
    found = []
    for group in architecture.of_type("AWS::ElasticLoadBalancingV2::TargetGroup"):
        members = list(_members(architecture, group, workers))
        for name in sorted(balancers.get(group.logical_id, ())):
            balancer = architecture.resources[name]
            parts = [(worker, port) for worker, port in members if worker.resource.exists is True]
            if group.exists is True and balancer.exists is True:
                found += [Connection(balancer, group, worker, port) for worker, port in parts]
    return found


def _balancers_of(architecture: Architecture) -> dict[str, set[str]]:
    """Which load balancers use each target group."""
    listeners: dict[str, str] = {}
    actions: list[tuple[str, Any]] = []
    for listener in architecture.of_type("AWS::ElasticLoadBalancingV2::Listener"):
        balancer = target_of(listener.get("LoadBalancerArn")) or ""
        if balancer in architecture.resources and listener.exists is True:
            listeners[listener.logical_id] = balancer
            actions.append((balancer, listener.get("DefaultActions")))
    for rule in architecture.of_type("AWS::ElasticLoadBalancingV2::ListenerRule"):
        balancer = listeners.get(target_of(rule.get("ListenerArn")) or "", "")
        if balancer and rule.exists is True:
            actions.append((balancer, rule.get("Actions")))
    found: dict[str, set[str]] = {}
    for balancer, value in actions:
        for name in _forwarded(value):
            found.setdefault(name, set()).add(balancer)
    return found


def _forwarded(actions: Any) -> Iterator[str]:
    for action in actions if isinstance(actions, Seq) else ():
        if not isinstance(action, Map):
            continue
        choices = [action.get("TargetGroupArn", ABSENT)]
        forward = action.get("ForwardConfig")
        groups = forward.get("TargetGroups") if isinstance(forward, Map) else None
        for item in groups if isinstance(groups, Seq) else ():
            if isinstance(item, Map):
                choices.append(item.get("TargetGroupArn", ABSENT))
        yield from (name for value in choices if (name := target_of(value)))


def _members(
    architecture: Architecture, group: Resource, workers: dict[str, Worker]
) -> Iterator[tuple[Worker, Any]]:
    """The workers behind a target group, each with the port that visitors reach."""
    usual = group.get("Port")
    targets = group.get("Targets")
    for target in targets if isinstance(targets, Seq) else ():
        if isinstance(target, Map) and (worker := workers.get(target_of(target.get("Id")) or "")):
            yield worker, target.get("Port", usual)
    for worker in workers.values():
        if worker.resource.type == "AWS::AutoScaling::AutoScalingGroup":
            listed = _listed(worker.resource.get("TargetGroupARNs"))
            if group.logical_id in map(target_of, listed):
                yield worker, usual
        elif worker.resource.type == "AWS::ECS::Service" and worker.subnets:
            for item in _listed(worker.resource.get("LoadBalancers")):
                if (
                    isinstance(item, Map)
                    and target_of(item.get("TargetGroupArn")) == group.logical_id
                ):
                    yield worker, item.get("ContainerPort", usual)


def is_fargate(service: Resource) -> Answer:
    launch = service.get("LaunchType")
    if launch is not ABSENT:
        return launch if isinstance(launch, Unknown) else to_text(launch) == "FARGATE"
    strategy = service.get("CapacityProviderStrategy")
    if isinstance(strategy, Unknown):
        return strategy
    providers = [
        item.get("CapacityProvider", ABSENT)
        for item in (strategy if isinstance(strategy, Seq) else ())
        if isinstance(item, Map)
    ]
    return any_of(
        p if isinstance(p, Unknown) else (to_text(p) or "").startswith("FARGATE") for p in providers
    )
