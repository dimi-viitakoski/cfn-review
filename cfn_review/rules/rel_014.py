"""REL-014: a role that isn't allowed to do what its service needs it for.

Only roles in the template, and only what the service does by itself, such as reading the queue
that starts a function. `jobs.py` and `own_jobs.py` say which service does what. What your own code
needs is another rule: REL-039.
"""

from collections.abc import Iterator
from typing import NamedTuple

from cfn_review.jobs import Path
from cfn_review.model import (
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    any_of,
    negate,
)
from cfn_review.own_jobs import all_jobs
from cfn_review.permissions import Need, lets_in, may, role_of, service_may


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    distrusted = set()
    lacking: dict[tuple[str, Path], _Gap] = {}
    for job in all_jobs(architecture):
        role = role_of(architecture, job.role)
        if role is None:
            continue
        here = [job.resource.exists, role.exists]
        missing: list[str] = []
        doubt: Unknown | None = None
        for need in job.needs:
            choice = (need,) if isinstance(need, Need) else need
            allowed = any_of(_may(architecture, role, job.service, one) for one in choice)
            answer = all_of([*here, negate(allowed)])
            if isinstance(answer, Unknown):
                doubt = answer if doubt is None else doubt
            elif answer:
                missing.append(" or ".join(one.action for one in choice))
        trusted = all_of([*here, negate(lets_in(role, job.service))])
        step = Evidence(job.text, job.resource.line_of(*job.path))
        if trusted is True:
            pair = (job.resource.logical_id, job.role_path)
            if pair not in distrusted:
                distrusted.add(pair)
                text = f"{role.logical_id} doesn't let {job.service} use it"
                yield Problem(job.resource, job.role_path, (step, Evidence(text, role.line)))
        elif missing:
            gap = lacking.setdefault(
                (job.resource.logical_id, job.role_path), _Gap(job.resource, role, [], [])
            )
            gap.steps.append(step)
            gap.missing.extend(action for action in missing if action not in gap.missing)
        elif doubt is not None:
            yield CouldNotCheck(job.resource, job.role_path, doubt)
    for (_, path), gap in lacking.items():
        text = f"nothing gives {gap.role.logical_id} {' and '.join(gap.missing)} for that"
        yield Problem(gap.resource, path, (*gap.steps, Evidence(text, gap.role.line)))


class _Gap(NamedTuple):
    """All that one role lacks for one resource."""

    resource: Resource
    role: Resource
    steps: list[Evidence]
    missing: list[str]


def _may(architecture: Architecture, role: Resource, service: str, need: Need) -> Answer:
    allowed = may(architecture, role, need)
    if service == "config.amazonaws.com" and allowed is False:
        return service_may(architecture, service, need)
    return allowed


RULE = Rule(
    id="REL-014",
    title="Role without the permissions its service needs",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The service uses this role, but AWS refuses what it has to do, because nothing "
    "is allowed unless a policy says so. Some services stop the deployment. Others "
    "deploy without an error and simply never work.",
    fix="Add the missing action to the role, only for the resource it's about. For files in a "
    "bucket, the resource ends in /*. The change takes effect within seconds and replaces nothing.",
    example="""
PolicyDocument:
  Version: "2012-10-17"
  Statement:
    - Effect: Allow
      Action:
        - sqs:ReceiveMessage
        - sqs:DeleteMessage
        - sqs:GetQueueAttributes
      Resource: !GetAtt Orders.Arn
""",
    docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html",
    check=check,
)
