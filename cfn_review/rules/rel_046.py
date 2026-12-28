"""REL-046: code that gets the ARN of something where it needs its URL or name, or the opposite.

The code has to be in the template, to see what it does with the variable. Without it, only a
variable with URL in its name that holds the ARN of a queue. DynamoDB, Secrets Manager and Lambda
take a name as well as an ARN, so they aren't here.
"""

import re
from collections.abc import Iterator
from typing import NamedTuple

from cfn_review.given import Path, workers
from cfn_review.model import (
    Architecture,
    AttributeRef,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    all_of,
    to_text,
)


class Form(NamedTuple):
    type: str
    wrong: tuple[str, ...]
    """What `!GetAtt` gives that doesn't work there."""
    needs: str


FORMS = {
    "QueueUrl": Form("AWS::SQS::Queue", ("Arn", "QueueName"), "the URL, which !Ref gives"),
    "Bucket": Form(
        "AWS::S3::Bucket",
        ("Arn", "DomainName", "RegionalDomainName", "WebsiteURL"),
        "the name, which !Ref gives",
    ),
    "StreamName": Form("AWS::Kinesis::Stream", ("Arn",), "the name, which !Ref gives"),
    "DeliveryStreamName": Form(
        "AWS::KinesisFirehose::DeliveryStream", ("Arn",), "the name, which !Ref gives"
    ),
    "TopicArn": Form("AWS::SNS::Topic", ("TopicName",), "the ARN, which !Ref gives"),
    "stateMachineArn": Form(
        "AWS::StepFunctions::StateMachine", ("Name",), "the ARN, which !Ref gives"
    ),
}
"""What the calls of each service take, by the name of the parameter."""

READ = r"""(?:os\.environ(?:\.get)?[\[(]\s*|os\.getenv\(\s*|process\.env(?:\.|\[\s*))["']?(\w+)"""
KEPT = re.compile(rf"\b(\w+)\s*=\s*{READ}")
CLASSES = {"Queue": "QueueUrl", "Bucket": "Bucket", "Topic": "TopicArn"}
"""In Python: `sqs.Queue(url)`, `s3.Bucket(name)`, `sns.Topic(arn)`."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for worker in workers(architecture):
        used = _used_as(worker.code or "")
        for path, value in worker.variables:
            target = architecture.resources.get(
                value.logical_id if isinstance(value, AttributeRef) else ""
            )
            if not isinstance(value, AttributeRef) or target is None:
                continue
            name = _name(worker.resource, path)
            uses = [u for u in used.get(name, ()) if _is_wrong(u, target, value.attribute)]
            by_name = (
                worker.code is None
                and _is_wrong("QueueUrl", target, value.attribute)
                and re.search(r"(?i)url", name) is not None
            )
            if not uses and not by_name:
                continue
            answer = all_of([worker.resource.exists, target.exists])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(worker.resource, path, answer)
            elif answer:
                use = uses[0] if uses else "QueueUrl"
                says = f"the code uses it as {use}" if uses else "its name says that it's a URL"
                steps = (
                    Evidence(
                        f"{name} is {target.logical_id}.{value.attribute}",
                        worker.resource.line_of(*path),
                    ),
                    Evidence(f"{says}, and that takes {FORMS[use].needs}", worker.resource.line),
                )
                severity = None if uses else Severity.MEDIUM
                yield Problem(worker.resource, path, steps, severity)


def _is_wrong(use: str, target: Resource, attribute: str) -> bool:
    return target.type == FORMS[use].type and attribute in FORMS[use].wrong


def _name(resource: Resource, path: Path) -> str:
    """Of a variable. In a container, the name stands next to the value."""
    if path[-1] == "Value":
        return to_text(resource.get(*path[:-1], "Name")) or ""
    return str(path[-1])


def _used_as(code: str) -> dict[str, list[str]]:
    """For each variable of the environment: the parameters of AWS calls that get it as it is."""
    kept: dict[str, set[str]] = {}
    for here, name in KEPT.findall(code):
        kept.setdefault(here, set()).add(name)
    found: dict[str, list[str]] = {}
    places = [(use, rf"\b{use}[\"']?\s*[=:]\s*") for use in FORMS]
    places += [(use, rf"\.{name}\(\s*") for name, use in CLASSES.items()]
    for use, start in places:
        for name in re.findall(rf"{start}{READ}[\"']?\s*[\])]?\s*(?=[,)}}\s]|$)", code):
            found.setdefault(name, []).append(use)
        for here in re.findall(rf"{start}(\w+)\s*(?=[,)}}])", code):
            if len(kept.get(here, ())) == 1 and _set_once(code, here):
                found.setdefault(next(iter(kept[here])), []).append(use)
    return found


def _set_once(code: str, name: str) -> bool:
    return len(re.findall(rf"\b{name}\s*=(?!=)", code)) == 1


RULE = Rule(
    id="REL-046",
    title="Variable that mixes up ARN, URL and name",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="A queue has a name, a URL and an ARN, and each call takes only one of them. With the "
    "wrong one the function starts, and then every call fails, although the permission is "
    "right.",
    fix="Give the variable what the call needs: !Ref returns the URL of a queue, the name"
    " of a bucket or stream, and the ARN of a topic. Policies need the ARN, so with "
    "nested stacks it's easy to hand over the wrong output. Changing a variable "
    "replaces nothing.",
    example="""
Environment:
  Variables:
    QUEUE_URL: !Ref Orders
""",
    docs="https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/"
    "sqs-queue-message-identifiers.html",
    check=check,
)
