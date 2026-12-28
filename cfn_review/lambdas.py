"""Which Lambda function a value means, and what calls it. Shared by the Lambda rules."""

from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Architecture,
    Map,
    Resource,
    Seq,
    Unknown,
    target_of,
    to_text,
)

Path = tuple[str | int, ...]

GAP = "?"
"""Stands for the unknown parts of a text. Never part of a function name or an ARN."""


ONE_FUNCTION: dict[str, tuple[str, ...]] = {
    "AWS::ApiGateway::Authorizer": ("AuthorizerUri",),
    "AWS::ApiGatewayV2::Authorizer": ("AuthorizerUri",),
    "AWS::ApiGatewayV2::Integration": ("IntegrationUri",),
    "AWS::SecretsManager::RotationSchedule": ("RotationLambdaARN",),
    "AWS::Logs::SubscriptionFilter": ("DestinationArn",),
    "AWS::Config::ConfigRule": ("Source", "SourceIdentifier"),
}
"""Where each of these names the function that it calls."""


class Functions:
    def __init__(self, architecture: Architecture) -> None:
        self.all = {f.logical_id: f for f in architecture.of_type("AWS::Lambda::Function")}
        self.names: dict[str, str] = {}
        self.unnamed: Unknown | None = None
        for logical_id, function in self.all.items():
            name = function.get("FunctionName")
            if isinstance(name, Unknown):
                self.unnamed = name
            elif text := to_text(name):
                self.names[text] = logical_id
        self.aliases: dict[str, str | Unknown | None] = {}
        for alias in architecture.of_type("AWS::Lambda::Alias", "AWS::Lambda::Version"):
            self.aliases[alias.logical_id] = self.find(alias.get("FunctionName"))

    def find(self, value: Any) -> str | Unknown | None:
        """The function's logical id, or None when the value means something else."""
        if target := target_of(value):
            return target if target in self.all else self.aliases.get(target)
        if isinstance(value, Unknown):
            linked = [link for link in value.links if link in self.all]
            if len(linked) == 1:
                return linked[0]
            found = self._by_text(GAP.join(value.pieces)) if value.pieces else value
            return value if isinstance(found, Unknown) else found
        return self._by_text(to_text(value) or "")

    def _by_text(self, text: str) -> str | Unknown | None:
        """From a name, or an ARN such as `arn:aws:lambda:eu-west-1:123456789012:function:x`."""
        parts = text.split(":")
        name = parts[0]
        if name == "arn":
            service = parts[2] if len(parts) > 2 else GAP
            if GAP not in service and service != "lambda":
                return None
            name = parts[6] if len(parts) > 6 and parts[5] == "function" else GAP
        elif len(parts) > 2 and parts[1] == "function":
            name = parts[2]  # the short form: `123456789012:function:x`
        if GAP in name:
            return Unknown("which function it means is unknown")
        return self.names.get(name, self.unnamed)


def calls(architecture: Architecture) -> Iterator[tuple[Resource, Path, Any]]:
    """Everything that EventBridge, S3 and SNS call: who, where it says so, and what."""
    for rule in architecture.of_type("AWS::Events::Rule"):
        yield from _items(rule, ("Targets",), "Arn")
    for bucket in architecture.of_type("AWS::S3::Bucket"):
        yield from _items(bucket, ("NotificationConfiguration", "LambdaConfigurations"), "Function")
    for topic in architecture.of_type("AWS::SNS::Topic"):
        yield from _items(topic, ("Subscription",), "Endpoint", only_lambda=True)
    for subscription in architecture.of_type("AWS::SNS::Subscription"):
        if _may_be_lambda(subscription.properties):
            yield subscription, ("Endpoint",), subscription.get("Endpoint")


def direct_calls(architecture: Architecture) -> Iterator[tuple[Resource, Path, Any]]:
    """What the other services call that need a permission: who, where it says so, and what."""
    for method in architecture.of_type("AWS::ApiGateway::Method"):
        if to_text(method.get("Integration", "Type")) in ("AWS", "AWS_PROXY"):
            yield method, ("Integration", "Uri"), method.get("Integration", "Uri")
    for kind, path in ONE_FUNCTION.items():
        for resource in architecture.of_type(kind):
            yield resource, path, resource.get(*path)
    for group in architecture.of_type("AWS::ElasticLoadBalancingV2::TargetGroup"):
        if to_text(group.get("TargetType")) == "lambda":
            yield from _items(group, ("Targets",), "Id")
    for topic_rule in architecture.of_type("AWS::IoT::TopicRule"):
        actions = topic_rule.get("TopicRulePayload", "Actions")
        for index in range(len(actions) if isinstance(actions, Seq) else 0):
            place: Path = ("TopicRulePayload", "Actions", index, "Lambda", "FunctionArn")
            if topic_rule.get(*place) is not ABSENT:
                yield topic_rule, place, topic_rule.get(*place)
    for pool in architecture.of_type("AWS::Cognito::UserPool"):
        moments = pool.get("LambdaConfig")
        for moment in moments if isinstance(moments, Map) else ():
            path = ("LambdaConfig", moment)
            if isinstance(moments[moment], Map) and "LambdaArn" in moments[moment]:
                path = (*path, "LambdaArn")
            yield pool, path, pool.get(*path)


def _items(
    resource: Resource, path: tuple[str, ...], key: str, only_lambda: bool = False
) -> Iterator[tuple[Resource, Path, Any]]:
    items = resource.get(*path)
    if isinstance(items, Unknown):
        yield resource, path, items
    for index, item in enumerate(items if isinstance(items, Seq) else []):
        if not only_lambda or _may_be_lambda(item):
            place: Path = (*path, index, key)
            yield resource, place, resource.get(*place)


def _may_be_lambda(subscription: Any) -> bool:
    protocol = subscription.get("Protocol", ABSENT) if isinstance(subscription, Map) else ABSENT
    if isinstance(protocol, Unknown) or isinstance(subscription, Unknown):
        return True  # what it calls tells more
    return to_text(protocol) == "lambda"
