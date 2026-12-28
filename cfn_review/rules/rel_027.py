"""REL-027: a key whose policy lets nobody change that policy.

Only when no statement gives that right to any account, user or role. Whether the right one has it
depends on who deploys.
"""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    as_bool,
    negate,
)
from cfn_review.permissions import names_action
from cfn_review.statements import AS_TEXT, has_effect, is_text, part

POLICY = ("KeyPolicy",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for key in architecture.of_type("AWS::KMS::Key"):
        policy = key.get(*POLICY)
        if policy is ABSENT:
            continue  # the default policy lets the account manage it
        answer = all_of([key.exists, negate(_is_manageable(policy))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(key, POLICY, answer)
        elif answer:
            text = (
                f"no statement lets an account, user or role change the policy of {key.logical_id}"
            )
            steps = [Evidence(text, key.line_of(*POLICY))]
            bypass = key.get("BypassPolicyLockoutSafetyCheck")
            if bypass is ABSENT or as_bool(bypass) is False:
                steps.append(Evidence("AWS refuses such a key, so the deployment fails", key.line))
            yield Problem(key, POLICY, tuple(steps))


def _is_manageable(policy: Any) -> Answer:
    if isinstance(policy, Unknown):
        return policy
    if is_text(policy):
        return AS_TEXT
    statements = part(policy, "Statement")
    return any_of(
        all_of(
            [
                has_effect(statement, "Allow"),
                _names_somebody(part(statement, "Principal")),
                names_action(statement, "kms:PutKeyPolicy"),
            ]
        )
        for statement in (statements if isinstance(statements, Seq) else (statements,))
    )


def _names_somebody(principal: Any) -> Answer:
    if isinstance(principal, Unknown):
        return principal
    return principal is not ABSENT and (
        isinstance(principal, str) or part(principal, "AWS") is not ABSENT
    )


RULE = Rule(
    id="REL-027",
    title="Encryption key without an administrator",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Only the key's own policy decides who gets in. If it names nobody, not even an "
    "administrator does. AWS normally refuses such a key. With that check turned off,"
    " nobody can change or delete the key any more without AWS Support.",
    fix="Add the statement of the default policy: it gives the account the right to manage the "
    "key, and lets IAM policies decide who may. It costs nothing and doesn't change what "
    "others may do with the key.",
    example="""
Statement:
  - Effect: Allow
    Principal:
      AWS: !Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:root
    Action: kms:*
    Resource: "*"
""",
    docs="https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html",
    check=check,
)
