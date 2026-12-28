"""What security groups let in. Shared by the rules about open ports."""

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    Map,
    Resource,
    Seq,
    Unknown,
    all_of,
    any_of,
    as_int,
    target_of,
    to_text,
)

EVERYONE = {"CidrIp": "0.0.0.0/0", "CidrIpv6": "::/0"}
TCP = ("tcp", "6")
UDP = ("udp", "17")
LAST_PORT = 65535


@dataclass(frozen=True)
class Ingress:
    """One ingress rule, written inside a security group or as its own resource."""

    resource: Resource
    path: tuple[str | int, ...]
    entry: Map | Unknown
    group_id: str | None
    """The security group it opens, when that is in the template."""

    @property
    def line(self) -> int:
        return self.resource.line_of(*self.path)


def ingress_rules(architecture: Architecture) -> Iterator[Ingress]:
    for group in architecture.of_type("AWS::EC2::SecurityGroup"):
        for path, entry in _inline_entries(group):
            if isinstance(entry, (Map, Unknown)):
                yield Ingress(group, path, entry, group.logical_id)
    for rule in architecture.of_type("AWS::EC2::SecurityGroupIngress"):
        yield Ingress(rule, (), rule.properties, target_of(rule.get("GroupId")))


def _inline_entries(group: Resource) -> list[tuple[tuple[str | int, ...], Any]]:
    name = "SecurityGroupIngress"
    entries = group.get(name)
    if isinstance(entries, Seq):
        return [((name, index), entry) for index, entry in enumerate(entries)]
    return [] if entries is ABSENT else [((name,), entries)]


# --- who may connect ----------------------------------------------------------------------


def from_everyone(entry: Map) -> Answer:
    return any_of(_is_everyone(entry.get(source, ABSENT)) for source in EVERYONE)


def open_sources(entry: Map) -> str:
    """The open addresses, for a report: `0.0.0.0/0 and ::/0`."""
    return " and ".join(
        everyone
        for source, everyone in EVERYONE.items()
        if _is_everyone(entry.get(source, ABSENT)) is True
    )


def _is_everyone(address: Any) -> Answer:
    if address is ABSENT:
        return False
    if isinstance(address, Unknown):
        return address
    try:
        return ipaddress.ip_network(to_text(address) or "", strict=False).prefixlen == 0
    except ValueError:
        return Unknown("the source address is not readable")


# --- to which ports -----------------------------------------------------------------------


def reaches_tcp_port(entry: Map, port: int) -> Answer:
    return _covers(entry, TCP, port, port)


def reaches_every_port(entry: Map) -> Answer:
    return _covers(entry, TCP + UDP, 1, LAST_PORT)


def _covers(entry: Map, protocols: tuple[str, ...], first: int, last: int) -> Answer:
    protocol = entry.get("IpProtocol", ABSENT)
    if isinstance(protocol, Unknown):
        return protocol
    name = to_text(protocol)
    if name is None:
        return Unknown("the protocol is missing or not readable")
    if name == "-1":
        return True  # every protocol and port, whatever range is written
    if name.lower() not in protocols:
        return False
    start = as_int(entry.get("FromPort", ABSENT))
    end = as_int(entry.get("ToPort", ABSENT))
    return all_of(
        [
            start if isinstance(start, Unknown) else start <= first,
            end if isinstance(end, Unknown) else last <= end,
        ]
    )
