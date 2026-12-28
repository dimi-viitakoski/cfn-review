"""SEC-003: a password or key written in the template itself.

Reads the template as written, so a value given with `--param` is never taken for one in the file.
The value itself never goes into a finding.
"""

import json
import re
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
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
PASSWORD_NAME = re.compile(r"(password|passwd|passphrase|pwd)[0-9]*$", re.IGNORECASE)
KEY_NAME = re.compile(
    r"(secret|token|credentials?|(api|access|secret|private|auth)[_-]?key)[0-9]*$", re.IGNORECASE
)
USER_NAME = re.compile(r"user([_-]?name)?[0-9]*$", re.IGNORECASE)
"""Often hidden with NoEcho too, but not a secret."""
KNOWN_FORMAT = re.compile(
    r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"  # AWS access key id
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bgh[pousr]_[0-9A-Za-z]{36}"  # GitHub
    r"|\bxox[abeprs]-[0-9A-Za-z-]{10}"  # Slack
)
ASSIGNED_PASSWORD = re.compile(
    r"(?:password|passwd|passphrase|pwd)[\"']?[ \t]*[=:][ \t]*[\"']?([^\s\"']+)", re.IGNORECASE
)
NO_SECRET = re.compile(
    r"arn:|https?://|/|\$|`|<|\{|%|(true|false|yes|no|none|null|disabled|enabled)$", re.IGNORECASE
)
"""Starts of values that point to a secret, are filled in later or switch something."""


PLACEHOLDER = re.compile(r"(replace|placeholder|todo|your)([-_ ]|$)", re.IGNORECASE)
"""Starts of values that somebody fills in after the deployment, with `put-secret-value`."""


def check(architecture: Architecture) -> Iterator[Problem]:
    for item in architecture.written:
        if item.type == "Parameter":
            yield from _check_parameter(item)
        elif item.type == "AWS::Lambda::Function":
            yield from _check_environment(item)
        elif item.type == "AWS::ECS::TaskDefinition":
            yield from _check_containers(item)
        elif item.type == "AWS::SecretsManager::Secret":
            yield from _check_stored_secret(item)
        elif path := USER_DATA.get(item.type):
            yield from _check_user_data(item, path)


def _check_parameter(parameter: Resource) -> Iterator[Problem]:
    if (to_text(parameter.get("Type")) or "").startswith("AWS::"):
        return  # its default is the name of something in the account
    value = to_text(parameter.get("Default")) or ""
    hidden = (to_text(parameter.get("NoEcho")) or "").lower() == "true"
    hidden = hidden and not USER_NAME.search(parameter.own_name)
    if _is_secret(parameter.own_name, value) or (hidden and _is_literal(value)):
        text = f"the default of parameter {parameter.logical_id} is a secret in plain text"
        yield _problem(parameter, ("Default",), text)


def _check_environment(function: Resource) -> Iterator[Problem]:
    path = ("Environment", "Variables")
    variables = function.get(*path)
    for name in variables if isinstance(variables, Map) else []:
        if any(_is_secret(name, text) for text in _choices(variables[name])):
            text = f"the environment variable {name} is a secret in plain text"
            yield _problem(function, (*path, name), text)


def _check_containers(task: Resource) -> Iterator[Problem]:
    """Each variable is a pair here: `{Name: DB_HOST, Value: example}`."""
    containers = task.get("ContainerDefinitions")
    for number in range(len(containers) if isinstance(containers, Seq) else 0):
        path = ("ContainerDefinitions", number, "Environment")
        variables = task.get(*path)
        for place, variable in enumerate(variables if isinstance(variables, Seq) else ()):
            name = to_text(variable.get("Name")) if isinstance(variable, Map) else None
            if name and any(_is_secret(name, text) for text in _choices(variable.get("Value"))):
                text = f"the environment variable {name} is a secret in plain text"
                yield _problem(task, (*path, place, "Value"), text)


def _check_stored_secret(secret: Resource) -> Iterator[Problem]:
    """The right place for a secret, but not when its value is written in the template."""
    for text in _choices(secret.get("SecretString")):
        if any(is_secret and not PLACEHOLDER.match(value) for value, is_secret in _stored(text)):
            yield _problem(secret, ("SecretString",), "SecretString is a secret in plain text")
            return


def _stored(text: str) -> Iterator[tuple[str, bool]]:
    """The values in a stored secret, often JSON with several, and whether each is a secret."""
    try:
        fields = json.loads(text)
    except (ValueError, RecursionError):
        fields = None
    if isinstance(fields, dict):
        for name, value in fields.items():
            if isinstance(value, str):
                yield value, _is_secret(name, value)
    else:
        yield text, _is_literal(text)


def _choices(value: Any) -> Iterator[str]:
    """The texts that a value can get: its own, in a Sub, or in the branches of an If."""
    if isinstance(value, Map):
        if isinstance(branches := value.get("Fn::If", ABSENT), Seq):
            for branch in branches[1:]:
                yield from _choices(branch)
        elif (template := value.get("Fn::Sub", ABSENT)) is not ABSENT:
            yield from _choices(template[0] if isinstance(template, Seq) and template else template)
    elif text := to_text(value):
        yield text


def _check_user_data(machine: Resource, path: tuple[str, ...]) -> Iterator[Problem]:
    for text in _all_texts(machine.get(*path)):
        assigned = (match[1] for match in ASSIGNED_PASSWORD.finditer(text))
        if KNOWN_FORMAT.search(text) or any(_is_literal(value) for value in assigned):
            yield _problem(machine, path, "the start-up script contains a secret in plain text")
            return


def _all_texts(value: Any) -> Iterator[str]:
    if isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from _all_texts(item)
    elif text := to_text(value):
        yield text


def _is_secret(name: str, value: str) -> bool:
    if KNOWN_FORMAT.search(value):
        return True
    if PASSWORD_NAME.search(name):
        return _is_literal(value)
    # A name like DB_SECRET may hold only the name of a secret, so the value must look random too.
    return bool(KEY_NAME.search(name)) and _is_literal(value) and _looks_random(value)


def _is_literal(value: str) -> bool:
    return bool(value.strip()) and not NO_SECRET.match(value.strip())


def _looks_random(value: str) -> bool:
    return bool(re.fullmatch(r"(?=.*[0-9])(?=.*[A-Za-z])[0-9A-Za-z+/=_.-]{16,}", value))


def _problem(item: Resource, path: tuple[str | int, ...], text: str) -> Problem:
    return Problem(item, path, (Evidence(text, item.line_of(*path)),))


RULE = Rule(
    id="SEC-003",
    title="Secret in the template",
    pillar=Pillar.SECURITY,
    severity=Severity.CRITICAL,
    why="Everyone who can read this file, its Git history or the stack can use the secret. "
    "Deleting it from the file later doesn't take it back.",
    fix="Change the secret first, because you must treat it as leaked. Then keep the new "
    "one in AWS Secrets Manager and refer to it from the template. "
    "GenerateSecretString creates one that nobody has seen. A Lambda function should "
    "read the secret while it runs instead of getting it in a variable, and a "
    "container gets it through Secrets instead of Environment. NoEcho hides a value "
    "in the console, but not in this file. Each secret in Secrets Manager has a small"
    " monthly price.",
    example="""
MasterUsername: "{{resolve:secretsmanager:example/database:SecretString:username}}"
MasterUserPassword: "{{resolve:secretsmanager:example/database:SecretString:password}}"
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/"
    "security-best-practices.html#creds",
    check=check,
)
