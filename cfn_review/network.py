"""How the subnets connect: subnet → route table → route → gateway, and subnet → zone.

A subnet is public when its route table has a route to an internet gateway. It's private only
when the template shows that there is none; anything else is Unknown.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    Evidence,
    Resource,
    Unknown,
    Zone,
    all_of,
    any_of,
    target_of,
    to_text,
)


class Via(Enum):
    INTERNET = "internet gateway"
    NAT = "NAT gateway"
    OTHER = "something else"


@dataclass(frozen=True)
class Route:
    resource: Resource
    via: Via | Unknown
    gateway: str | Unknown | None
    """The gateway's logical id, or None when it is not in the template."""


@dataclass(frozen=True)
class Gateways:
    """The gateways that a set of routes leads to."""

    named: dict[str, Answer]
    others: Answer
    """The answer for any other gateway: Unknown when a route's gateway can't be read."""

    def leads_to(self, gateway: str) -> Answer:
        return self.named.get(gateway, self.others)


@dataclass(frozen=True)
class Subnet:
    resource: Resource
    zone: Zone | Unknown
    table: str | Unknown | None
    """The route table's logical id, or None for the main table of a new VPC."""
    public: Answer
    evidence: tuple[Evidence, ...]
    """The steps that show a public subnet; empty for the others."""
    routes: tuple[Route, ...]
    """Routes known to be in its route table. More may exist when `public` is Unknown."""
    gateways: Gateways


@dataclass(frozen=True)
class Network:
    subnets: dict[str, Subnet]
    loose_gateways: Gateways
    """From routes that may belong to any route table."""
    gaps: tuple[Unknown, ...]
    """Why the template may not show everything."""

    def find(self, value: Any) -> Subnet | Unknown:
        """The subnet that a property points to."""
        if isinstance(value, Unknown):
            return value
        subnet = self.subnets.get(target_of(value) or "")
        return subnet or Unknown("a subnet is not in the template")

    def users_of(self, gateway: str) -> tuple[list[Subnet], list[Unknown]]:
        """The subnets with a route to this gateway, and a reason for each that may have one."""
        users: list[Subnet] = []
        doubts: list[Unknown] = []
        loose = self.loose_gateways.leads_to(gateway)
        if loose is True:  # the route is certain, but not whose it is
            loose = Unknown(f"a route to {gateway} may belong to its route table")
        for subnet in self.subnets.values():
            uses: Answer
            if isinstance(subnet.table, Unknown):
                uses = subnet.table
            else:
                uses = any_of([subnet.gateways.leads_to(gateway), loose])
                uses = all_of([subnet.resource.exists, uses])
            if isinstance(uses, Unknown):
                name = subnet.resource.logical_id
                doubts.append(Unknown(f"{name} may use {gateway}: {uses.reason}"))
            elif uses:
                users.append(subnet)
        return users, doubts


def build_network(architecture: Architecture) -> Network:
    builder = _Builder(architecture)
    subnets = architecture.of_type("AWS::EC2::Subnet")
    return Network(
        {subnet.logical_id: builder.subnet(subnet) for subnet in subnets},
        _gateways(builder.loose_routes),
        tuple(builder.gaps),
    )


def several_zones(zones: Iterable[Zone | Unknown]) -> Answer:
    """Whether these cover at least two zones. Two that certainly differ decide it."""
    values: dict[str, set[str]] = defaultdict(set)
    doubts: list[Unknown] = []
    for zone in zones:
        if isinstance(zone, Unknown):
            doubts.append(zone)
        else:
            values[zone.kind].add(zone.value)
    if any(len(group) > 1 for group in values.values()):
        return True
    if doubts:
        return doubts[0]
    if len(values) > 1:
        return Unknown("the Availability Zones are written in different ways")
    return False


class _Builder:
    def __init__(self, architecture: Architecture) -> None:
        self.resources = architecture.resources
        self.gaps: list[Unknown] = []
        if architecture.generated:
            self.gaps.append(Unknown("some resources are generated at deploy time"))
        self.associations: dict[str, list[Resource]] = defaultdict(list)
        self.loose_associations: list[Unknown] = []
        self.routes: dict[str, list[Route]] = defaultdict(list)
        self.loose_routes: list[Route] = []
        self.tables: dict[str | None, tuple[Answer, tuple[Route, ...], Gateways]] = {}
        for association in architecture.of_type("AWS::EC2::SubnetRouteTableAssociation"):
            self.add_association(association)
        for resource in architecture.of_type("AWS::EC2::Route"):
            self.add_route(resource)
        self.loose_answer = self.any_loose_route()

    def add_association(self, association: Resource) -> None:
        subnet = association.get("SubnetId")
        target = target_of(subnet)
        if target and self.is_a(target, "AWS::EC2::Subnet"):
            self.associations[target].append(association)
        elif target or isinstance(subnet, Unknown):
            reason = f"{association.logical_id} may give it another route table"
            self.loose_associations.append(Unknown(reason))

    def add_route(self, resource: Resource) -> None:
        table = resource.get("RouteTableId")
        target = target_of(table)
        route = Route(resource, self.via(resource), _gateway(resource))
        if target and self.is_a(target, "AWS::EC2::RouteTable"):
            self.routes[target].append(route)
        elif target or isinstance(table, Unknown):
            self.loose_routes.append(route)

    def is_a(self, logical_id: str, type_name: str) -> bool:
        resource = self.resources.get(logical_id)
        return resource is not None and resource.type == type_name

    def via(self, route: Resource) -> Via | Unknown:
        gateway = route.get("GatewayId")
        if isinstance(gateway, Unknown):
            return gateway
        if gateway is ABSENT:
            return Via.OTHER if route.get("NatGatewayId") is ABSENT else Via.NAT
        target, text = target_of(gateway), to_text(gateway) or ""
        if text.startswith("igw-") or (target and self.is_a(target, "AWS::EC2::InternetGateway")):
            return Via.INTERNET
        if text.startswith("vgw-") or (target and self.is_a(target, "AWS::EC2::VPNGateway")):
            return Via.OTHER
        return Unknown(f"the gateway of {route.logical_id} is not recognised")

    # --- one subnet -----------------------------------------------------------------------

    def subnet(self, subnet: Resource) -> Subnet:
        association = self.association(subnet)
        if isinstance(association, Unknown):
            return Subnet(subnet, _zone(subnet), association, association, (), (), _gateways(()))
        table = self.table(subnet, association)
        if isinstance(table, Unknown):
            return Subnet(subnet, _zone(subnet), table, table, (), (), _gateways(()))
        public, routes, gateways = self.contents(table)
        evidence = _evidence(subnet, association, table, routes) if public is True else ()
        return Subnet(subnet, _zone(subnet), table, public, evidence, routes, gateways)

    def association(self, subnet: Resource) -> Resource | Unknown | None:
        """The one that names this subnet, or None when it follows the main route table."""
        named = self.associations.get(subnet.logical_id, [])
        certain = [association for association in named if association.exists is True]
        if len(certain) == 1:
            return certain[0]  # a subnet can have only one, so the others don't matter
        if certain:
            return Unknown("it has more than one route table association")
        maybe = [a.exists for a in named if isinstance(a.exists, Unknown)]
        doubts = [*maybe, *self.loose_associations[:1], *self.gaps]
        return doubts[0] if doubts else None

    def table(self, subnet: Resource, association: Resource | None) -> str | Unknown | None:
        """The route table's logical id, or None for the main table of a new VPC."""
        if association is None:
            vpc = target_of(subnet.get("VpcId"))
            if vpc and self.is_a(vpc, "AWS::EC2::VPC"):
                return None
            return Unknown("it uses the main route table of a VPC that is not in the template")
        value = association.get("RouteTableId")
        if isinstance(value, Unknown):
            return value
        table = target_of(value)
        if table and self.is_a(table, "AWS::EC2::RouteTable"):
            return table
        return Unknown("its route table is not in the template")

    def contents(self, table: str | None) -> tuple[Answer, tuple[Route, ...], Gateways]:
        """Whether a route table leads to the internet, and its routes. Worked out once each."""
        if table not in self.tables:
            # A new VPC's main route table has only a local route, so no routes means private.
            routes = tuple(self.routes.get(table, ())) if table else ()
            answers = [all_of([route.resource.exists, _to_internet(route)]) for route in routes]
            self.tables[table] = (
                any_of([*answers, self.loose_answer]),
                routes,
                _gateways(routes),
            )
        return self.tables[table]

    def any_loose_route(self) -> Answer:
        """No when nothing else could add an internet route to a table; otherwise Unknown."""
        answers: list[Answer] = []
        for route in self.loose_routes:
            doubt = Unknown(f"{route.resource.logical_id} may belong to its route table")
            answers.append(all_of([doubt, _to_internet(route)]))
        return any_of([*answers, *self.gaps])


def _gateway(route: Resource) -> str | Unknown | None:
    gateway = route.get("GatewayId")
    if gateway is ABSENT:
        gateway = route.get("NatGatewayId")
    return gateway if isinstance(gateway, Unknown) else target_of(gateway)


def _gateways(routes: Iterable[Route]) -> Gateways:
    found: dict[str, list[Answer]] = defaultdict(list)
    unknown: list[Answer] = []
    for route in routes:
        if isinstance(route.gateway, Unknown):
            unknown.append(all_of([route.resource.exists, route.gateway]))
        elif route.gateway:
            found[route.gateway].append(route.resource.exists)
    others = any_of(unknown)
    return Gateways({name: any_of([*answers, others]) for name, answers in found.items()}, others)


def _to_internet(route: Route) -> Answer:
    return route.via if isinstance(route.via, Unknown) else route.via is Via.INTERNET


def _evidence(
    subnet: Resource, association: Resource | None, table: str | None, routes: tuple[Route, ...]
) -> tuple[Evidence, ...]:
    if association is None or table is None:
        return ()
    route = next(
        r.resource for r in routes if _to_internet(r) is True and r.resource.exists is True
    )
    return (
        Evidence(f"{subnet.logical_id} uses route table {table}", association.line),
        Evidence(f"{table} has a route to an internet gateway", route.line_of("GatewayId")),
    )


def _zone(subnet: Resource) -> Zone | Unknown:
    for name, kind in (("AvailabilityZone", "name"), ("AvailabilityZoneId", "id")):
        value = subnet.get(name)
        if isinstance(value, (Zone, Unknown)):
            return value
        if value is not ABSENT:
            text = to_text(value)
            return Zone(kind, text) if text else Unknown("its Availability Zone is not readable")
    return Unknown("its Availability Zone is not set, so AWS chooses it")
