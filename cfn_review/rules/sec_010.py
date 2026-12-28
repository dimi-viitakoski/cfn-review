"""SEC-010: a password that a parameter puts into a start-up script.

SEC-003 finds secrets written in the file. Here the file is clean, but the finished script isn't.
"""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    Architecture,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    to_text,
)

USER_DATA = {
    "AWS::EC2::Instance": ("UserData",),
    "AWS::EC2::LaunchTemplate": ("LaunchTemplateData", "UserData"),
    "AWS::AutoScaling::LaunchConfiguration": ("UserData",),
}
SECRET_NAME = re.compile(r"(password|passwd|passphrase|pwd|secret|token)[0-9]*$", re.IGNORECASE)
USER_NAME = re.compile(r"user([_-]?name)?[0-9]*$", re.IGNORECASE)
"""Often hidden with NoEcho too, but not a secret."""
FILLED_IN = re.compile(r"\$\{([A-Za-z0-9/-]+)\}")


def check(architecture: Architecture) -> Iterator[Problem]:
    secrets = {
        item.logical_id: item
        for item in architecture.written
        if item.type == "Parameter" and _is_secret(item)
    }
    for machine in architecture.written:
        path = USER_DATA.get(machine.type)
        used = [name for name in _parameters(machine.get(*path)) if name in secrets] if path else []
        if path and used:
            name = used[0]
            text = f"the start-up script contains the value of {name}"
            steps = (
                Evidence(f"parameter {name} is a secret", secrets[name].line),
                Evidence(text, machine.line_of(*path)),
            )
            yield Problem(machine, path, steps)


def _is_secret(parameter: Resource) -> bool:
    name = parameter.own_name
    if (to_text(parameter.get("Type")) or "").startswith("AWS::") or USER_NAME.search(name):
        return False
    hidden = (to_text(parameter.get("NoEcho")) or "").lower() == "true"
    return hidden or bool(SECRET_NAME.search(name))


def _parameters(value: Any) -> Iterator[str]:
    """The names that a script takes in with Ref or Sub."""
    if isinstance(value, Map):
        if name := to_text(value.get("Ref")):
            yield name
        template = value.get("Fn::Sub")
        for text in template if isinstance(template, Seq) else (template,):
            yield from FILLED_IN.findall(to_text(text) or "")
        for item in value.values():
            yield from _parameters(item)
    elif isinstance(value, Seq):
        for item in value:
            yield from _parameters(item)


RULE = Rule(
    id="SEC-010",
    title="Password in a start-up script",
    pillar=Pillar.SECURITY,
    severity=Severity.MEDIUM,
    why="NoEcho hides the value in CloudFormation, but EC2 shows the finished script to everyone "
    "who may look at the server's settings, and to every program that runs on the server.",
    fix="Keep the password in Secrets Manager and let the script fetch it while it runs, with a "
    "role that may read only this secret. Then change the password, because the old one stays "
    "visible in old launch template versions. A new start-up script restarts or replaces the "
    "server. Each secret has a small monthly price.",
    example="""
UserData:
  Fn::Base64: !Sub |
    #!/bin/bash
    aws secretsmanager get-secret-value --secret-id ${DatabaseSecret} --region ${AWS::Region}
""",
    docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html",
    check=check,
)
