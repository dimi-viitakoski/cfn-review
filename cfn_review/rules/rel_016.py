"""REL-016: an AWS service should put something in a queue, topic or bucket, but isn't let in.

It needs the policy of the queue, topic or bucket, and, when that is encrypted, the policy of the
key as well. For Lambda functions there is REL-012. A policy about the wrong resource is REL-017.
"""

from collections.abc import Iterator
from typing import Any, NamedTuple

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
    negate,
    target_of,
    to_text,
)
from cfn_review.permissions import (
    Need,
    key_lets_in,
    key_of,
    policies_on,
    service_may,
    strays,
)
from cfn_review.statements import part
from cfn_review.uses import is_passed_on, texts_in

Path = tuple[str | int, ...]

BUCKET, QUEUE, TOPIC = "AWS::S3::Bucket", "AWS::SQS::Queue", "AWS::SNS::Topic"
SEND = {QUEUE: "sqs:SendMessage", TOPIC: "sns:Publish"}
KEY = {QUEUE: ("KmsMasterKeyId",), TOPIC: ("KmsMasterKeyId",)}


LOG_WRITERS: dict[str, tuple[Path, tuple[str, ...]]] = {
    "AWS::OpenSearchService::Domain": (
        ("LogPublishingOptions",),
        ("es.amazonaws.com", "opensearchservice.amazonaws.com"),
    ),
    "AWS::Elasticsearch::Domain": (("LogPublishingOptions",), ("es.amazonaws.com",)),
    "AWS::Route53::HostedZone": (("QueryLoggingConfig",), ("route53.amazonaws.com",)),
}
"""Services that write to a log group only when a log policy of the account names them."""


class Delivery(NamedTuple):
    sender: Resource
    path: Path
    service: str
    need: Need
    source: Resource
    """What `aws:SourceArn` has to be: often the sender itself."""
    by_policy: bool = True
    """False when the service needs only the key, because the account lets it in."""
    severity: Severity | None = None


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    misnamed = {t.logical_id for _, _, targets in strays(architecture) for t in targets}
    locked: dict[tuple[str, str], list[Delivery]] = {}
    for delivery in _deliveries(architecture):
        sender, target = delivery.sender, delivery.need.target
        assert target is not None
        if target.logical_id in misnamed:
            continue  # REL-017 reports the cause
        exist = [sender.exists, target.exists]
        if delivery.by_policy:
            may = service_may(architecture, delivery.service, delivery.need, delivery.source)
            if may is False and _may_get_policy(architecture, target):
                may = Unknown("another stack may add a policy to it")
            answer = all_of([*exist, negate(may)])
            if isinstance(answer, Unknown):
                yield CouldNotCheck(sender, delivery.path, answer)
                continue
            if answer:
                yield _not_let_in(architecture, delivery, target)
                continue
        answer = all_of([*exist, negate(_key_allows(architecture, target, delivery.service))])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(sender, delivery.path, answer)
        elif answer:
            locked.setdefault((target.logical_id, delivery.service), []).append(delivery)
    for (name, service), deliveries in locked.items():
        yield _locked_out(architecture.resources[name], service, deliveries)
    yield from _logs(architecture)
    yield from _unusable_encryption(architecture)


def _may_get_policy(architecture: Architecture, target: Resource) -> bool:
    has_one = any(True for _ in policies_on(architecture, target))
    return not has_one and is_passed_on(architecture, target.logical_id)


def _logs(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    """Only when the template has log policies, as the account may have others already."""
    policies = [
        policy
        for policy in architecture.of_type("AWS::Logs::ResourcePolicy")
        if policy.exists is not False
    ]
    texts = "\n".join(text for policy in policies for text in texts_in(policy.properties))
    if any(_hides_who(policy) for policy in policies):
        return
    for writer in architecture.of_type(*LOG_WRITERS):
        path, services = LOG_WRITERS[writer.type]
        named = any(service in texts for service in services)
        if not policies or named or writer.get(*path) is ABSENT:
            continue
        if isinstance(writer.exists, Unknown):
            yield CouldNotCheck(writer, path, writer.exists)
        elif writer.exists:
            goal = f"{writer.logical_id} writes logs as {services[0]}"
            policy = policies[0]
            text = f"{policy.logical_id} doesn't let that service in"
            steps = (Evidence(goal, writer.line_of(*path)), Evidence(text, policy.line))
            yield Problem(writer, path, steps)


def _hides_who(policy: Resource) -> bool:
    """Whether it can't be read which service a log policy lets in."""
    document = policy.get("PolicyDocument")
    statements = part(document, "Statement")
    items = statements if isinstance(statements, Seq) else (statements,)
    values = [document, *items]
    values += [value for item in items for value in _who(part(item, "Principal"))]
    return any(isinstance(value, Unknown) and not any(value.pieces) for value in values)


def _who(principal: Any) -> tuple[Any, ...]:
    return (principal, part(principal, "Service"))


def _not_let_in(architecture: Architecture, delivery: Delivery, target: Resource) -> Problem:
    sender, need = delivery.sender, delivery.need
    text = (
        f"no policy lets {delivery.service} do {need.action} there for {delivery.source.logical_id}"
    )
    if need.inside:
        text += f", in the folder {need.inside}"
    line = next((p.line for p in policies_on(architecture, target)), target.line)
    goal = f"{sender.logical_id} works with {target.logical_id}"
    steps = (Evidence(goal, sender.line_of(*delivery.path)), Evidence(text, line))
    return Problem(sender, delivery.path, steps, delivery.severity)


def _locked_out(target: Resource, service: str, deliveries: list[Delivery]) -> Problem:
    """One result for the key, whatever the number of senders."""
    key = KEY[target.type]
    text = f"{target.logical_id} is encrypted with a key that doesn't let {service} in"
    first, others = deliveries[0], len({d.sender.logical_id for d in deliveries}) - 1
    goal = f"{first.sender.logical_id} works with {target.logical_id}"
    if others:
        goal += f", and so do {others} more" if others > 1 else ", and so does 1 more"
    line = first.sender.line_of(*first.path)
    return Problem(target, key, (Evidence(goal, line), Evidence(text, target.line_of(*key))))


def _key_allows(architecture: Architecture, target: Resource, service: str) -> Answer:
    """AWS services can't use the standard key of SQS or SNS, only a key with a policy for them."""
    value = target.get(*KEY[target.type]) if target.type in KEY else ABSENT
    if value is ABSENT:
        return True
    if (to_text(value) or "").rpartition("alias/")[2] in ("aws/sqs", "aws/sns"):
        return False
    key = key_of(architecture, value)
    if key is None:
        return True  # a key from outside the template may well let it in
    return key_lets_in(key, service, "kms:GenerateDataKey")


# --- who sends what -----------------------------------------------------------------------


def _deliveries(architecture: Architecture) -> Iterator[Delivery]:
    yield from _rules(architecture)
    yield from _subscriptions(architecture)
    yield from _notifications(architecture)
    yield from _alarms(architecture)
    yield from _trails(architecture)
    yield from _websites(architecture)
    yield from _access_logs(architecture)


def _to(
    architecture: Architecture, sender: Resource, path: Path, service: str, **more: Any
) -> Iterator[Delivery]:
    """A delivery to the queue or topic that a setting names."""
    target = architecture.resources.get(target_of(sender.get(*path)) or "")
    if target is not None and target.type in SEND:
        yield Delivery(
            sender,
            path,
            f"{service}.amazonaws.com",
            Need(SEND[target.type], target),
            more.pop("source", sender),
            **more,
        )


def _places(resource: Resource, *path: str) -> Iterator[Path]:
    items = resource.get(*path)
    for number in range(len(items) if isinstance(items, Seq) else 0):
        yield (*path, number)


def _rules(architecture: Architecture) -> Iterator[Delivery]:
    for rule in architecture.of_type("AWS::Events::Rule"):
        for place in _places(rule, "Targets"):
            if rule.get(*place, "RoleArn") is ABSENT:  # with a role, the role decides
                yield from _to(architecture, rule, (*place, "Arn"), "events")
            yield from _to(architecture, rule, (*place, "DeadLetterConfig", "Arn"), "events")


def _subscriptions(architecture: Architecture) -> Iterator[Delivery]:
    for item in architecture.of_type("AWS::SNS::Subscription"):
        topic = architecture.resources.get(target_of(item.get("TopicArn")) or "")
        if topic is not None and topic.type == TOPIC:
            for path in (("Endpoint",), ("RedrivePolicy", "deadLetterTargetArn")):
                yield from _to(architecture, item, path, "sns", source=topic)
    for topic in architecture.of_type(TOPIC):
        for place in _places(topic, "Subscription"):
            yield from _to(architecture, topic, (*place, "Endpoint"), "sns")


def _notifications(architecture: Architecture) -> Iterator[Delivery]:
    for bucket in architecture.of_type(BUCKET):
        for kind, name in (("QueueConfigurations", "Queue"), ("TopicConfigurations", "Topic")):
            for place in _places(bucket, "NotificationConfiguration", kind):
                yield from _to(architecture, bucket, (*place, name), "s3")


def _alarms(architecture: Architecture) -> Iterator[Delivery]:
    for alarm in architecture.of_type("AWS::CloudWatch::Alarm", "AWS::CloudWatch::CompositeAlarm"):
        for place in _places(alarm, "AlarmActions"):
            yield from _to(architecture, alarm, place, "cloudwatch", by_policy=False)


def _trails(architecture: Architecture) -> Iterator[Delivery]:
    for trail in architecture.of_type("AWS::CloudTrail::Trail"):
        bucket = architecture.resources.get(target_of(trail.get("S3BucketName")) or "")
        if bucket is None or bucket.type != BUCKET:
            continue
        prefix = trail.get("S3KeyPrefix")
        folder = "" if isinstance(prefix, Unknown) else "AWSLogs/"
        if to_text(prefix):
            folder = f"{to_text(prefix)}/AWSLogs/"
        need = Need("s3:PutObject", bucket, objects=True, inside=folder)
        yield Delivery(trail, ("S3BucketName",), "cloudtrail.amazonaws.com", need, trail)


def _access_logs(architecture: Architecture) -> Iterator[Delivery]:
    """A canned ACL lets S3 in as well, for older buckets. With a new bucket only a policy does."""
    for bucket, target in _logged(architecture):
        by_acl = target.get("AccessControl")
        if to_text(by_acl) == "LogDeliveryWrite" or isinstance(by_acl, Unknown):
            continue
        folder = to_text(bucket.get("LoggingConfiguration", "LogFilePrefix")) or ""
        need = Need("s3:PutObject", target, objects=True, inside=folder)
        path = ("LoggingConfiguration",)
        yield Delivery(
            bucket, path, "logging.s3.amazonaws.com", need, bucket, True, Severity.MEDIUM
        )


def _logged(architecture: Architecture) -> Iterator[tuple[Resource, Resource]]:
    """Each bucket with access logs, and the bucket where they go: itself when none is named."""
    for bucket in architecture.of_type(BUCKET):
        if not isinstance(bucket.get("LoggingConfiguration"), Map):
            continue
        name = bucket.get("LoggingConfiguration", "DestinationBucketName")
        target = bucket if name is ABSENT else architecture.resources.get(target_of(name) or "")
        if target is not None and target.type == BUCKET:
            yield bucket, target


def _unusable_encryption(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    """Access logs need a bucket that encrypts with SSE-S3, whatever the policies say."""
    place: Path = ("BucketEncryption", "ServerSideEncryptionConfiguration", 0)
    path = (*place, "ServerSideEncryptionByDefault", "SSEAlgorithm")
    seen = set()
    for bucket, target in _logged(architecture):
        kind = to_text(target.get(*path)) or ""
        if target.logical_id in seen or not kind.startswith("aws:kms"):
            continue
        seen.add(target.logical_id)
        answer = all_of([bucket.exists, target.exists])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(target, path, answer)
        elif answer:
            line = bucket.line_of("LoggingConfiguration")
            goal = f"{bucket.logical_id} sends its access logs to {target.logical_id}"
            text = "they need SSE-S3 (AES256): with KMS, you may not be able to open them"
            steps = (Evidence(goal, line), Evidence(text, target.line_of(*path)))
            yield Problem(target, path, steps, Severity.MEDIUM)


def _websites(architecture: Architecture) -> Iterator[Delivery]:
    for site in architecture.of_type("AWS::CloudFront::Distribution"):
        for place in _places(site, "DistributionConfig", "Origins"):
            origin = site.get(*place)
            bucket = architecture.resources.get(target_of(site.get(*place, "DomainName")) or "")
            control = origin.get("OriginAccessControlId") if isinstance(origin, Map) else None
            if bucket is None or bucket.type != BUCKET or control is None or control == "":
                continue
            need = Need("s3:GetObject", bucket, objects=True)
            yield Delivery(site, (*place, "DomainName"), "cloudfront.amazonaws.com", need, site)


RULE = Rule(
    id="REL-016",
    title="AWS service without permission to deliver",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="Nothing arrives. A queue, topic or bucket refuses other AWS services unless its own "
    "policy lets them in, and an encrypted one also needs a key that does. With SNS and "
    "EventBridge, and with the access logs of S3, nobody sees an error; notifications of S3 and "
    "CloudTrail stop the deployment.",
    fix="Add a policy for the service, limited to the sender with aws:SourceArn. If the target is "
    "encrypted, use a key of your own and let the service use kms:GenerateDataKey and kms:Decrypt "
    "in the key's policy: the standard AWS key can't be changed. A key of your own has a small "
    "monthly price. Only a bucket for S3 access logs is different: it needs SSE-S3 (AES256).",
    example="""
PolicyDocument:
  Version: "2012-10-17"
  Statement:
    - Effect: Allow
      Principal:
        Service: sns.amazonaws.com
      Action: sqs:SendMessage
      Resource: !GetAtt Orders.Arn
      Condition:
        ArnEquals:
          aws:SourceArn: !Ref NewOrders
""",
    docs="https://docs.aws.amazon.com/sns/latest/dg/subscribe-sqs-queue-to-sns-topic.html",
    check=check,
)
