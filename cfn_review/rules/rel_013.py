"""REL-013: a Lambda function in a VPC, in a subnet that gives it no way out.

High when the template shows what it can't reach: something outside the VPC that its role or its
environment variables name, without a VPC endpoint for it. In a public subnet it's low without such
a proof, because people often expect internet access there. In a private one it may be on purpose.
"""

from collections.abc import Iterator
from typing import NamedTuple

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
    target_of,
)
from cfn_review.network import Network, build_network
from cfn_review.permissions import Need, asks_for, role_of
from cfn_review.uses import may_mention
from cfn_review.workers import Worker, has_endpoint, is_cut_off, why_cut_off

SUBNETS = ("VpcConfig", "SubnetIds")
VARIABLES = ("Environment", "Variables")

OUTSIDE = {
    "AWS::DynamoDB::Table": ("dynamodb", ("GetItem", "PutItem", "UpdateItem", "Query", "Scan")),
    "AWS::S3::Bucket": ("s3", ("GetObject", "PutObject")),
    "AWS::SQS::Queue": ("sqs", ("SendMessage",)),
    "AWS::SNS::Topic": ("sns", ("Publish",)),
    "AWS::SecretsManager::Secret": ("secretsmanager", ("GetSecretValue",)),
    "AWS::Events::EventBus": ("events", ("PutEvents",)),
    "AWS::StepFunctions::StateMachine": ("states", ("StartExecution",)),
}
"""Services that a function reaches over the network, and what its own code does there. Reading the
queue or stream that starts it isn't one of them: Lambda does that itself."""


class Use(NamedTuple):
    service: str
    evidence: Evidence


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    network = build_network(architecture)
    functions = Functions(architecture)
    for function in functions.all.values():
        listed = function.get(*SUBNETS)
        if listed is ABSENT or function.get("VpcConfig", "Ipv6AllowedForDualStack") is not ABSENT:
            continue  # over IPv6, a public subnet can work
        subnets = tuple(listed) if isinstance(listed, Seq) else (listed,)
        worker = Worker(function, function, ("VpcConfig",), (), subnets, False, None)
        cut_off = all_of([function.exists, is_cut_off(architecture, network, worker)])
        uses = [
            use
            for use in _uses(architecture, functions, function)
            if has_endpoint(architecture, use.service) is False
        ]
        if uses and isinstance(cut_off, Unknown):
            yield CouldNotCheck(function, SUBNETS, cut_off)
        elif uses and cut_off:
            steps = [uses[0].evidence, *why_cut_off(architecture, network, worker)]
            missing = " or ".join(dict.fromkeys(use.service for use in uses))
            text = f"there is no VPC endpoint for {missing} either"
            steps.append(Evidence(text, function.line_of(*SUBNETS)))
            yield Problem(function, SUBNETS, tuple(steps), Severity.HIGH)
        else:
            yield from _in_public(network, function, subnets)


def _in_public(
    network: Network, function: Resource, items: tuple[object, ...]
) -> Iterator[Problem | CouldNotCheck]:
    subnets = [network.find(item) for item in items]
    public: list[Answer] = [s if isinstance(s, Unknown) else s.public for s in subnets]
    answer = all_of([function.exists, any_of(public)])
    if isinstance(answer, Unknown):
        yield CouldNotCheck(function, SUBNETS, answer)
    elif answer:
        subnet = next(s for s in subnets if not isinstance(s, Unknown) and s.public is True)
        text = f"{function.logical_id} runs in {subnet.resource.logical_id}"
        step = Evidence(text, function.line_of(*SUBNETS))
        yield Problem(function, SUBNETS, (step, *subnet.evidence))


def _uses(architecture: Architecture, functions: Functions, function: Resource) -> Iterator[Use]:
    """What the function's own code works with, as far as the template tells."""
    name = function.logical_id
    variables = function.get(*VARIABLES)
    named = {
        target_of(value): key
        for key, value in (variables.items() if isinstance(variables, Map) else ())
    }
    role = role_of(architecture, function.get("Role"))
    by_lambda = _used_by_lambda(architecture, functions, function)
    for resource in architecture.of_type(*OUTSIDE):
        if resource.logical_id in by_lambda:
            continue
        service, actions = OUTSIDE[resource.type]
        if resource.logical_id in named:
            text = f"{name} gets {resource.logical_id} in its environment variables"
            line = function.line_of(*VARIABLES, named[resource.logical_id])
            yield Use(service, Evidence(text, line))
            continue
        for action in actions if role is not None else ():
            need = Need(f"{service}:{action}", resource, objects=service == "s3")
            place = next(iter(asks_for(architecture, role, need)), None) if role else None
            if place is not None:
                text = f"the role of {name} is for {need.action} on {resource.logical_id}"
                yield Use(service, Evidence(text, place[0].line_of(*place[1])))
                break


def _used_by_lambda(
    architecture: Architecture, functions: Functions, function: Resource
) -> set[str | None]:
    """Where the service itself puts what failed. That works without a way out."""
    found: set[str | None] = set(may_mention(function.get("DeadLetterConfig")))
    configs = ("AWS::Lambda::EventInvokeConfig", "AWS::Lambda::EventSourceMapping")
    for config in architecture.of_type(*configs):
        if functions.find(config.get("FunctionName")) == function.logical_id:
            found.update(may_mention(config.get("DestinationConfig")))
    return found


RULE = Rule(
    id="REL-013",
    title="Lambda function without access outside its VPC",
    pillar=Pillar.RELIABILITY,
    severity=Severity.LOW,
    why="A function in a VPC never gets a public address, not even in a public subnet. If it calls "
    "a website, or an AWS service outside the VPC such as DynamoDB, it waits until it times out.",
    fix="If the function only calls AWS services, add VPC endpoints for them: those for S3 and "
    "DynamoDB are free, the others have an hourly price. If it needs the internet, use private "
    "subnets with a route to a NAT gateway, which has an hourly price as well. If it needs nothing "
    "in the VPC, remove VpcConfig.",
    example="""
VpcConfig:
  SecurityGroupIds:
    - !Ref FunctionGroup
  SubnetIds:
    - !Ref PrivateSubnetA
    - !Ref PrivateSubnetB
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc-internet.html",
    check=check,
)
