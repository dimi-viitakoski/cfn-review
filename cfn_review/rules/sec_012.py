"""SEC-012: a role for GitHub Actions that lets in more workflows than its owner's.

Critical when somebody else's repository fits. Medium when every repository of the organisation
fits. One repository with every branch is common and stays silent.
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
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    target_of,
    to_text,
)
from cfn_review.statements import has_effect, names_the_others, part

GITHUB = "token.actions.githubusercontent.com"
TRUST = ("AssumeRolePolicyDocument", "Statement")
SUBJECT = f"{GITHUB}:sub"
OWNER_KEYS = (
    SUBJECT,
    f"{GITHUB}:repository",
    f"{GITHUB}:repository_owner",
    f"{GITHUB}:repository_id",
    f"{GITHUB}:repository_owner_id",
)
GAP = "\0"
"""Stands for the unknown parts of a text, such as a parameter with the organisation's name."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for role in architecture.of_type("AWS::IAM::Role"):
        statements = role.get(*TRUST)
        for number, statement in enumerate(statements if isinstance(statements, Seq) else ()):
            if not _is_for_github(architecture, statement):
                continue
            path = (*TRUST, number)
            condition = part(statement, "Condition")
            unread = next((part for part in _tests(condition) if isinstance(part, Unknown)), True)
            answer: Answer = all_of([role.exists, has_effect(statement, "Allow"), unread])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(role, path, answer)
            elif answer:
                yield from _judge(role, path, condition)


def _judge(
    role: Resource, path: tuple[str | int, ...], condition: Any
) -> Iterator[Problem | CouldNotCheck]:
    found = list(_owners(condition))
    line = role.line_of(*path)
    if not found:
        text = f"{role.logical_id} trusts GitHub without saying whose repository"
        yield Problem(role, path, (Evidence(text, line),))
        return
    if any(key != SUBJECT for key, _, _ in found):
        return  # another condition names the repository or its owner
    for _, value, like in found:
        if isinstance(value, Unknown) and not "".join(value.pieces):
            yield CouldNotCheck(role, path, value)
            return
        text = GAP.join(value.pieces) if isinstance(value, Unknown) else to_text(value) or ""
        if not like:
            continue
        start = re.match(r"repo:([^/]*)(/?)([^:]*)", text)
        owner, slash, name = start.groups() if start else ("*", "", "")
        # The newer form adds fixed ids, as in `owner@123/name@456`. No name can contain an `@`.
        owner, name = owner.split("@")[0], name.split("@")[0]
        shown = text.replace(GAP, "...")
        if "*" in owner or "?" in owner or (not slash and GAP not in owner):
            step = Evidence(f"`{shown}` also fits repositories of other owners", line)
            yield Problem(role, path, (step,))
            return
        if name == "*":
            step = Evidence(f"`{shown}` fits every repository of the owner", line)
            yield Problem(role, path, (step,), Severity.MEDIUM)
            return


def _tests(condition: Any) -> tuple[Any, ...]:
    return tuple(condition.values()) if isinstance(condition, Map) else (condition,)


def _owners(condition: Any) -> Iterator[tuple[str, Any, bool]]:
    """Each value that says whose workflow it is, and whether `*` works as a wildcard there."""
    for operator, tests in condition.items() if isinstance(condition, Map) else ():
        if names_the_others(operator):
            continue  # everyone but these
        for key, value in tests.items() if isinstance(tests, Map) else ():
            if key.lower() in OWNER_KEYS:
                for item in value if isinstance(value, Seq) else (value,):
                    yield key.lower(), item, "like" in operator.lower()


def _is_for_github(architecture: Architecture, statement: Any) -> bool:
    provider = part(part(statement, "Principal"), "Federated")
    if provider is ABSENT:
        return False
    if isinstance(provider, Unknown):
        links: tuple[str | None, ...] = provider.links
        if GITHUB in "".join(provider.pieces):
            return True
    else:
        links = (target_of(provider),)
        if GITHUB in (to_text(provider) or ""):
            return True
    for link in links:
        found = architecture.resources.get(link or "")
        if found is not None and GITHUB in (to_text(found.get("Url")) or ""):
            return True
    return False


RULE = Rule(
    id="SEC-012",
    title="Role that too many GitHub workflows may use",
    pillar=Pillar.SECURITY,
    severity=Severity.CRITICAL,
    why="Everyone on GitHub can write a workflow that asks for this role. Only the condition "
    "on `sub` keeps them out. Without the slash after the name, `repo:example*` also fits an "
    "account called `example-evil`, which anyone can register.",
    fix="Name the owner, the repository and the branch or environment that deploys. Test it "
    "with a run afterwards: a workflow that no longer fits simply can't log in. If the role "
    "was open, look in CloudTrail for AssumeRoleWithWebIdentity calls that you don't know.",
    example="""
Condition:
  StringEquals:
    token.actions.githubusercontent.com:aud: sts.amazonaws.com
    token.actions.githubusercontent.com:sub: repo:example/shop:ref:refs/heads/main
""",
    docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html",
    check=check,
)
