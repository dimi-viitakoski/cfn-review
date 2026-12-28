"""COST-004: an Elastic IP address that nothing uses.

Any reference to the address counts as use: a NAT gateway, an association, or a start-up script
that attaches it.
"""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    any_of,
    to_text,
)
from cfn_review.uses import mentions

IN_TEXT = re.compile(r"\$\{([A-Za-z0-9/-]+)")
"""`${Address}` or `${Address.AllocationId}` inside a Sub."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    addresses = architecture.of_type("AWS::EC2::EIP")
    if not addresses:
        return
    used = _uses(architecture)
    generated = Unknown("some resources are generated at deploy time")
    for address in addresses:
        instance = address.get("InstanceId")
        attached = any_of(
            [
                instance if isinstance(instance, Unknown) else instance is not ABSENT,
                used.get(address.logical_id, False),
                generated if architecture.generated else False,
            ]
        )
        if isinstance(attached, Unknown):
            yield CouldNotCheck(address, (), attached)
        elif not attached:
            text = f"nothing in this template uses {address.logical_id}"
            yield Problem(address, (), (Evidence(text, address.line),))


def _uses(architecture: Architecture) -> dict[str, Answer]:
    """For each name that something refers to: yes, or Unknown when that isn't certain."""
    used: dict[str, Answer] = {}
    for item in architecture.written:
        if item.type == "Output":
            exists: Answer = Unknown("an output passes it on, so something else may use it")
        elif item.logical_id in architecture.resources:
            exists = architecture.resources[item.logical_id].exists
        else:
            continue  # a parameter, or left out by a condition
        for name in _references(item.properties):
            if item.type == "Output" and name not in architecture.handed_out:
                continue  # only for a stack that is reviewed too, which is asked below
            if name != item.logical_id:
                used[name] = any_of([used.get(name, False), exists])
    for user in architecture.resources.values() if architecture.stacks else ():
        for name in mentions(user.properties):
            if name != user.logical_id:
                used[name] = any_of([used.get(name, False), user.exists])
    return used


def _references(value: Any) -> Iterator[str]:
    if isinstance(value, Seq):
        for item in value:
            yield from _references(item)
    elif isinstance(value, Map):
        for key, item in value.items():
            first = item[0] if isinstance(item, Seq) and item else item
            text = to_text(first) or ""
            if key == "Ref":
                yield text
            elif key == "Fn::GetAtt":
                yield text.split(".")[0]
            elif key == "Fn::Sub":
                yield from IN_TEXT.findall(text)
            yield from _references(item)


RULE = Rule(
    id="COST-004",
    title="Unused Elastic IP address",
    pillar=Pillar.COST_OPTIMIZATION,
    severity=Severity.LOW,
    why="AWS charges for every public IPv4 address by the hour, even when nothing uses it.",
    fix="Remove the address, or attach it to what needs it. A removed address goes back to AWS and "
    "you normally can't get the same one again, so check first that no DNS record or firewall "
    "outside AWS still uses it.",
    example="""
Attachment:
  Type: AWS::EC2::EIPAssociation
  Properties:
    AllocationId: !GetAtt Address.AllocationId
    InstanceId: !Ref Server
""",
    docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/elastic-ip-addresses-eip.html",
    check=check,
)
