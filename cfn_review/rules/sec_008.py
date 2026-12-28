"""SEC-008: something the whole internet can reach, with a role that may do everything.

Only looks at roles in the template: about any other role it can't say anything useful.

Medium when the way in isn't proven, but the role has the ready-made policy AdministratorAccess.
checkov reports full rights that are written out, but not this one.
"""

from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.ingress import TCP, UDP, from_everyone, ingress_rules
from cfn_review.lambdas import Functions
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
    any_of,
    to_text,
)
from cfn_review.network import Network, build_network
from cfn_review.permissions import policies_of, role_of
from cfn_review.statements import has_effect, part, statements_of
from cfn_review.workers import (
    Connection,
    Worker,
    connections,
    find_workers,
    group_of,
    has_public_address,
    is_internet_facing,
)

Path = tuple[str | int, ...]
ADMINISTRATOR = "policy/AdministratorAccess"


class Power(NamedTuple):
    """A place in the template that allows everything."""

    resource: Resource
    path: Path
    answer: Answer


class Door(NamedTuple):
    """A way in from the internet to code with this role."""

    role: str
    answer: Answer
    evidence: Evidence


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    reported = set()
    for door in _doors(architecture):
        role = architecture.resources[door.role]
        for power in _powers(architecture, role):
            place = (power.resource.logical_id, power.path)
            answer = all_of([power.answer, role.exists, door.answer])
            if answer is False or place in reported:
                continue
            reported.add(place)
            if isinstance(answer, Unknown) and not _is_ready_made(power):
                yield CouldNotCheck(power.resource, power.path, answer)
            elif isinstance(answer, Unknown):
                reported.remove(place)
            else:
                line = power.resource.line_of(*power.path)
                text = f"{door.role} may do everything with everything in the account"
                yield Problem(power.resource, power.path, (door.evidence, Evidence(text, line)))
    for name, runner in _runners(architecture):
        for power in _powers(architecture, architecture.resources[name]):
            place = (power.resource.logical_id, power.path)
            role = architecture.resources[name]
            answer = all_of([power.answer, role.exists, runner.exists])
            if place in reported or not _is_ready_made(power) or answer is False:
                continue
            reported.add(place)
            if isinstance(answer, Unknown):
                yield CouldNotCheck(power.resource, power.path, answer)
                continue
            line = power.resource.line_of(*power.path)
            steps = (
                Evidence(f"{runner.logical_id} runs with the role {name}", runner.line),
                Evidence(f"{name} may do everything with everything in the account", line),
            )
            yield Problem(power.resource, power.path, steps, Severity.MEDIUM)


def _is_ready_made(power: Power) -> bool:
    return "ManagedPolicyArns" in power.path and power.answer is True


def _runners(architecture: Architecture) -> Iterator[tuple[str, Resource]]:
    """Servers, containers and functions, with the name of their role."""
    for worker in find_workers(architecture).values():
        if found := role_of(architecture, worker.role):
            yield found.logical_id, worker.resource
    for function in architecture.of_type("AWS::Lambda::Function"):
        if found := role_of(architecture, function.get("Role")):
            yield found.logical_id, function


# --- the open door ------------------------------------------------------------------------


def _doors(architecture: Architecture) -> list[Door]:
    """Certain ones first, so that a doubt about one never hides another."""
    doors = [*_workers(architecture), *_functions(architecture)]
    return sorted(doors, key=lambda door: door.answer is not True)


def _workers(architecture: Architecture) -> Iterator[Door]:
    network = build_network(architecture)
    workers = find_workers(architecture)
    links = connections(architecture, workers)
    for name, worker in workers.items():
        found = role_of(architecture, worker.role)
        if found is None:
            continue
        role = found.logical_id
        exists = worker.resource.exists
        direct = all_of([exists, _is_reachable(architecture, network, worker)])
        text = f"everyone on the internet can connect to {name}, which has the role {role}"
        yield Door(role, direct, Evidence(text, worker.resource.line))
        for link in links:
            if link.worker is worker:
                answer = _is_open_balancer(architecture, link)
                text = f"{link.balancer.logical_id} passes everyone's requests to {name}"
                evidence = Evidence(f"{text}, which has the role {role}", link.balancer.line)
                yield Door(role, answer, evidence)


def _is_reachable(architecture: Architecture, network: Network, worker: Worker) -> Answer:
    if not worker.subnets:
        in_public: Answer = Unknown("it runs in the default network")
    else:
        subnets = [network.find(item) for item in worker.subnets]
        in_public = any_of(s if isinstance(s, Unknown) else s.public for s in subnets)
    return all_of(
        [
            _is_open(architecture, worker.groups),
            in_public,
            has_public_address(architecture, network, worker) if worker.subnets else in_public,
        ]
    )


def _is_open_balancer(architecture: Architecture, link: Connection) -> Answer:
    groups = link.balancer.get("SecurityGroups")
    is_open: Answer
    if groups is ABSENT:
        is_network = to_text(link.balancer.get("Type")) == "network"
        is_open = is_network or Unknown("the load balancer uses the default security group")
    elif isinstance(groups, Seq):
        is_open = _is_open(architecture, tuple(group_of(architecture, item) for item in groups))
    else:
        is_open = Unknown("the security groups of the load balancer are unknown")
    return all_of([is_internet_facing(link.balancer), is_open])


def _is_open(architecture: Architecture, groups: tuple[str | Unknown, ...]) -> Answer:
    answers: list[Answer] = [group for group in groups if isinstance(group, Unknown)]
    for rule in ingress_rules(architecture):
        if rule.group_id in groups:
            entry = rule.entry
            answer = entry if isinstance(entry, Unknown) else _lets_everyone_in(entry)
            answers.append(all_of([rule.resource.exists, answer]))
    return any_of(answers)


def _lets_everyone_in(entry: Map) -> Answer:
    protocol = entry.get("IpProtocol", ABSENT)
    if not isinstance(protocol, Unknown):
        connects = (to_text(protocol) or "").lower() in (*TCP, *UDP, "-1")
        return all_of([connects, from_everyone(entry)])
    return all_of([protocol, from_everyone(entry)])


def _functions(architecture: Architecture) -> Iterator[Door]:
    """A function URL without a login. It also needs a permission for everyone."""
    functions = Functions(architecture)
    invited: dict[str, list[Answer]] = {}
    for permission in architecture.of_type("AWS::Lambda::Permission"):
        name = functions.find(permission.get("FunctionName"))
        if isinstance(name, str):
            principal = permission.get("Principal")
            is_everyone = principal if isinstance(principal, Unknown) else to_text(principal) == "*"
            invited.setdefault(name, []).append(all_of([permission.exists, is_everyone]))
    for url in architecture.of_type("AWS::Lambda::Url"):
        name = functions.find(url.get("TargetFunctionArn"))
        if not isinstance(name, str):
            continue
        function = functions.all[name]
        found = role_of(architecture, function.get("Role"))
        if found is not None:
            role = found.logical_id
            login = url.get("AuthType")
            is_open = login if isinstance(login, Unknown) else to_text(login) == "NONE"
            answers = [url.exists, function.exists, is_open, any_of(invited.get(name, []))]
            text = f"everyone on the internet can call {name}, which has the role {role}"
            yield Door(role, all_of(answers), Evidence(text, url.line_of("AuthType")))


# --- the power ----------------------------------------------------------------------------


def _powers(architecture: Architecture, role: Resource) -> Iterator[Power]:
    limit = role.get("PermissionsBoundary")
    unlimited = limit is ABSENT or Unknown("a permissions boundary may limit the role")
    for power in _all_powers(architecture, role):
        yield power._replace(answer=all_of([power.answer, unlimited]))


def _all_powers(architecture: Architecture, role: Resource) -> Iterator[Power]:
    for policy in policies_of(architecture, role):
        if policy.named is None:
            yield from _in_policy(policy.resource, policy.path)
        else:
            yield Power(policy.resource, policy.path, _is_administrator(policy.named))


def _is_administrator(item: Any) -> Answer:
    if isinstance(item, Unknown):  # often only the partition: `arn:${AWS::Partition}:iam::...`
        end = item.pieces[-1] if item.pieces else ""
        return end.endswith(ADMINISTRATOR) if end else item
    return (to_text(item) or "").endswith(f":aws:{ADMINISTRATOR}")


def _in_policy(policy: Resource, start: Path) -> Iterator[Power]:
    for path, statement in statements_of(policy, start):
        limit = part(statement, "Condition")
        answers = [
            policy.exists,
            has_effect(statement, "Allow"),
            _has_star(part(statement, "Action"), ("*", "*:*")),
            _has_star(part(statement, "Resource"), ("*",)),
            limit if isinstance(limit, Unknown) else limit is ABSENT,
        ]
        yield Power(policy, path, all_of(answers))


def _has_star(value: Any, stars: tuple[str, ...]) -> Answer:
    return any_of(_is_star(item, stars) for item in (value if isinstance(value, Seq) else (value,)))


def _is_star(item: Any, stars: tuple[str, ...]) -> Answer:
    if isinstance(item, Unknown):
        # `arn:${AWS::Partition}:s3:::example` can't become a star.
        return item if "".join(item.pieces) in ("", *stars) else False
    return to_text(item) in stars


RULE = Rule(
    id="SEC-008",
    title="Server or function with administrator rights",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="One mistake in the application is enough to lose the whole account. Whoever takes over "
    "this server or function also gets its role, and this role may read, change and delete "
    "everything.",
    fix="Allow only the actions and resources that the code really uses. IAM Access Analyzer can "
    "suggest them from what the role did before. A forgotten permission makes the application "
    "fail with AccessDenied, so try the new policy in a test stack first.",
    example="""
Statement:
  - Effect: Allow
    Action: s3:GetObject
    Resource: !Sub ${Files.Arn}/*
""",
    docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    check=check,
)
