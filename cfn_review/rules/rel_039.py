"""REL-039: a function or container that may not use what it's given.

It gets a table, a bucket or a secret in a variable or its command, and its role has no right to it.
When the code is in the template, the calls in it say which right it needs. Without the code it's
only medium, and only when the role allows none of the usual actions. A variable that several
functions share (Globals in SAM) proves nothing then, and neither does the name of a function.
"""

from collections import Counter
from collections.abc import Iterator

from cfn_review.given import (
    ALSO_USES,
    USES,
    Path,
    Worker,
    calls_in,
    files_in,
    given_to,
    need_of,
    uses_aws,
    workers,
)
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
from cfn_review.permissions import may, role_of

Found = tuple[Path, Resource, str, str, Answer]
"""Where it's given, what, how it's used, what is missing, and whether it's allowed."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    everyone = list(workers(architecture))
    places = Counter(_place(w.resource, path) for w in everyone for path, _ in w.variables)
    for worker in everyone:
        resource = worker.resource
        role = role_of(architecture, resource.get(*worker.role))
        if role is None:
            continue
        seen = set()
        for path, target, use, missing, allowed in _uses(architecture, worker, role):
            answer = all_of([resource.exists, target.exists, role.exists, negate(allowed)])
            if (target.logical_id, missing) in seen or answer is False:
                continue
            seen.add((target.logical_id, missing))
            guess = path[: len(worker.variables_at)] == worker.variables_at and worker.code is None
            if guess and (
                isinstance(answer, Unknown)
                or isinstance(resource.get("Code", "ZipFile"), Unknown)  # it may be right here
                or places[_place(resource, path)] > 1
                or target.type == "AWS::Lambda::Function"
            ):
                continue
            if isinstance(answer, Unknown):
                yield CouldNotCheck(resource, path, answer)
                continue
            steps = (
                Evidence(use, resource.line_of(*path)),
                Evidence(f"nothing gives {role.logical_id} {missing} for that", role.line),
            )
            yield Problem(resource, path, steps, Severity.MEDIUM if guess else None)


def _place(resource: Resource, path: Path) -> tuple[str, int, Path]:
    """Where a variable is written. A line alone isn't enough: two stacks can have the same one, and
    a line can hold several variables. One from Globals has the same place in each function."""
    return resource.logical_id.rpartition("/")[0], resource.line_of(*path), path


def _uses(architecture: Architecture, worker: Worker, role: Resource) -> Iterator[Found]:
    given: dict[str, tuple[Path, Resource]] = {}
    for path, value in worker.variables:
        target = given_to(architecture, value)
        if target is not None:
            given.setdefault(target.logical_id, (path, target))
    name = worker.resource.logical_id
    for path, target in given.values():
        needs = {action: need_of(action, target) for action in USES[target.type]}
        if worker.code is None:
            less_usual = [need_of(a, target) for a in ALSO_USES.get(target.type, ())]
            allowed = any_of(may(architecture, role, n) for n in (*needs.values(), *less_usual))
            use = f"{name} is given {target.logical_id}"
            yield path, target, use, f"any of {', '.join(needs)}", allowed
            continue
        if not uses_aws(worker.code):
            continue
        others = [other for _, other in given.values() if other.type == target.type]
        for action, need in needs.items():
            call = calls_in(worker.code, action)
            if call is None:
                continue
            # With several of a kind, the code may mean any of them.
            allowed = any_of(may(architecture, role, need._replace(target=o)) for o in others)
            use = f"{name} is given {target.logical_id}, and its code calls {call}"
            yield path, target, use, action, allowed
    for path, bucket, file, choice in files_in(architecture, worker.command):
        allowed = any_of(may(architecture, role, need) for need in choice)
        use = f"{name} works with `{file}` in {bucket.logical_id}"
        yield path, bucket, use, " or ".join(need.action for need in choice), allowed


RULE = Rule(
    id="REL-039",
    title="Application without permission for a resource it uses",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The code starts and then fails with AccessDenied, each time. Nothing goes wrong "
    "during the deployment, because CloudFormation doesn't compare the variable with the role.",
    fix="Allow the role the action that the code uses, only for this resource. For files in a "
    "bucket, the resource ends in /*. If the role names another resource than the variable, "
    "one of the two is a mistake: check which one you mean.",
    example="""
PolicyDocument:
  Version: "2012-10-17"
  Statement:
    - Effect: Allow
      Action:
        - dynamodb:PutItem
        - dynamodb:DeleteItem
      Resource: !GetAtt Orders.Arn
""",
    docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html",
    check=check,
)
