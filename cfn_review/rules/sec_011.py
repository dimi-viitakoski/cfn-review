"""SEC-011: an IAM access key that the template makes.

High when the secret half is also shown in an output, where everyone who may see the stack can
read it.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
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
    to_text,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    outputs = [item for item in architecture.written if item.type == "Output"]
    for key in architecture.of_type("AWS::IAM::AccessKey"):
        if isinstance(key.exists, Unknown):
            yield CouldNotCheck(key, (), key.exists)
        elif key.exists:
            name = key.logical_id
            steps = [Evidence(f"{name} is a key that works until somebody deletes it", key.line)]
            shown = [o for o in outputs if _shows_secret(o.get("Value"), name)]
            steps += [
                Evidence(f"output {o.logical_id} shows its secret", o.line_of("Value"))
                for o in shown
            ]
            yield Problem(key, (), tuple(steps), Severity.HIGH if shown else None)


def _shows_secret(value: Any, name: str) -> bool:
    if isinstance(value, (Map, Seq)):
        if isinstance(value, Map) and (found := value.get("Fn::GetAtt")) is not None:
            parts = found if isinstance(found, Seq) else [found]
            return ".".join(to_text(part) or "" for part in parts) == f"{name}.SecretAccessKey"
        items = value.values() if isinstance(value, Map) else value
        return any(_shows_secret(item, name) for item in items)
    return f"${{{name}.SecretAccessKey}}" in (to_text(value) or "")


RULE = Rule(
    id="SEC-011",
    title="Access key made by the template",
    pillar=Pillar.SECURITY,
    severity=Severity.MEDIUM,
    why="An access key works from anywhere and never expires. Keys like this end up in files and "
    "Git repositories, and whoever finds one can do everything its user may do.",
    fix="Use a role instead: it gives out keys that expire by themselves. Servers, "
    "functions and containers can have one, and so can GitHub Actions, through OpenID"
    " Connect. First move everything that uses the key, because it stops working when"
    " you remove it here. If only a key is possible, store it in Secrets Manager, "
    "never in an output.",
    example="""
AppRole:
  Type: AWS::IAM::Role
  Properties:
    AssumeRolePolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            Service: ec2.amazonaws.com
          Action: sts:AssumeRole
""",
    docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    check=check,
)
