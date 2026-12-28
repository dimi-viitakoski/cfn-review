"""Turn SAM types into the resources that AWS makes of them at deploy time, with the same names.

Follows "Generated CloudFormation resources for AWS SAM" in the SAM developer guide, as far as a
rule can look at the result. Everything keeps its line in the template. A type that is not handled
here stays as it is, and the report says so.
"""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

from cfn_review.model import Map, Seq, to_text
from cfn_review.template import RawResource, Template, TemplateError, references

PREFIX = "AWS::Serverless::"
SAME_THING = {
    "Api": "AWS::ApiGateway::RestApi",
    "Function": "AWS::Lambda::Function",
    "HttpApi": "AWS::ApiGatewayV2::Api",
    "LayerVersion": "AWS::Lambda::LayerVersion",
    "SimpleTable": "AWS::DynamoDB::Table",
}
EVENT_RULES = {
    "CloudWatchEvent": ("Pattern", "EventPattern"),
    "EventBridgeRule": ("Pattern", "EventPattern"),
    "Schedule": ("Schedule", "ScheduleExpression"),
}
"""The kinds of trigger that become an EventBridge rule, and the setting that says when."""
BUCKET = "AWS::S3::Bucket"
MANAGED_POLICY = "arn:aws:iam::aws:policy/"
MAX_COPIES = 500_000
"""Values that Globals may add in total: a tiny template could ask for gigabytes."""


def expand(template: Template) -> Template:
    if not any(raw.type.startswith(PREFIX) for raw in template.resources.values()):
        return template
    _check_size(template)
    resources: dict[str, RawResource] = {}
    made: list[RawResource] = []
    notifications: dict[str, Seq] = defaultdict(lambda: Seq(0))
    for name, raw in template.resources.items():
        kind = raw.type.removeprefix(PREFIX)
        if kind == raw.type or kind not in SAME_THING:
            resources[name] = raw
            continue
        shared = template.globals.get(kind)
        properties = _merge(_wanted(shared, raw.ignore_globals), raw.properties)
        raw = _with(replace(raw, type=SAME_THING[kind]), properties)
        if kind == "Function" and not _is_call(properties):
            raw, parts = _function(raw)
            made += parts
            for bucket, item in _bucket_events(raw):
                notifications[bucket].add(item, item.line)
        resources[name] = raw
    for part in made:
        resources.setdefault(part.logical_id, part)
    for name, items in notifications.items():
        if name in resources and resources[name].type == BUCKET:
            resources[name] = _notify(resources[name], items)
    return replace(template, resources=resources)


# --- Globals ------------------------------------------------------------------------------


def _check_size(template: Template) -> None:
    kinds = [raw.type.removeprefix(PREFIX) for raw in template.resources.values()]
    if sum(kinds.count(k) * _size(shared) for k, shared in template.globals.items()) > MAX_COPIES:
        raise TemplateError("its Globals add far too much to its resources")


def _size(value: Any) -> int:
    items = value.values() if isinstance(value, Map) else value if isinstance(value, Seq) else ()
    return 1 + sum(map(_size, items))


def _wanted(shared: Any, ignored: Any) -> Map:
    """The settings from Globals that a resource takes."""
    result = Map(0)
    for key, value in shared.items() if isinstance(shared, Map) else ():
        if ignored != "*" and not (isinstance(ignored, Seq) and key in ignored):
            result.put(key, value, shared.lines[key])
    return result


def _merge(shared: Any, own: Any) -> Any:
    """Maps are merged, lists are joined, and for everything else the resource wins."""
    if isinstance(shared, Seq) and isinstance(own, Seq):
        joined = Seq(own.line)
        for items in (shared, own):
            for item, line in zip(items, items.lines, strict=True):
                joined.add(item, line)
        return joined
    if not isinstance(shared, Map) or not isinstance(own, Map) or _is_call(shared) or _is_call(own):
        return own
    result = _copy(shared)
    for key, value in own.items():
        result.put(key, _merge(shared[key], value) if key in shared else value, own.lines[key])
    return result


# --- a function and what comes with it ----------------------------------------------------


def _function(raw: RawResource) -> tuple[RawResource, list[RawResource]]:
    """The function itself, and the resources made for it."""
    parts = _Parts(raw)
    properties = _copy(raw.properties)
    if "DeadLetterQueue" in properties:
        line = properties.lines["DeadLetterQueue"]
        properties.put("DeadLetterConfig", properties["DeadLetterQueue"], line)
    if properties.get("Role") is None:  # missing or empty
        role = _policies(properties.get("Policies"), raw.line, "VpcConfig" in properties)
        for target in (
            _get(properties, "DeadLetterQueue", "TargetArn"),
            _get(properties, "EventInvokeConfig", "DestinationConfig", "OnFailure", "Destination"),
            _get(properties, "EventInvokeConfig", "DestinationConfig", "OnSuccess", "Destination"),
        ):
            if target is not None:
                role["Policies"].add(_may_send(target, raw.line), raw.line)
        parts.make("Role", "IAM::Role", _map(raw.line, **role))
        properties.put("Role", _call("Fn::GetAtt", f"{raw.logical_id}Role.Arn", raw.line), raw.line)
    if alias := to_text(properties.get("AutoPublishAlias")):
        settings = _map(properties.lines["AutoPublishAlias"], FunctionName=parts.this)
        parts.make(f"Alias{alias}", "Lambda::Alias", settings)
    parts.deployment(properties.get("DeploymentPreference"))
    parts.address(properties.get("FunctionUrlConfig"))
    parts.failures(properties.get("EventInvokeConfig"))
    for event, kind, settings in _events(properties):
        parts.trigger(event, kind, settings)
    return _with(raw, properties), parts.made


CALLERS = {
    "S3": "s3",
    "SNS": "sns",
    "Api": "apigateway",
    "HttpApi": "apigateway",
    "Cognito": "cognito-idp",
    "CloudWatchLogs": "logs",
    "IoTRule": "iot",
}
"""The service behind each kind of event for which SAM adds a permission."""


class _Parts:
    """What SAM makes next to one function. Each name starts with the name of the function."""

    def __init__(self, function: RawResource) -> None:
        self.function = function
        self.name = function.logical_id
        self.this = _call("Ref", self.name, function.line)
        self.made: list[RawResource] = []

    def make(self, suffix: str, kind: str, settings: Map) -> None:
        condition, line = self.function.condition, settings.line
        part = RawResource(f"{self.name}{suffix}", f"AWS::{kind}", condition, settings, line)
        self.made.append(_with(part, settings))

    def allow(self, suffix: str, principal: str, line: int) -> None:
        settings = _map(line, FunctionName=self.this, Principal=principal)
        self.make(suffix, "Lambda::Permission", settings)

    def deployment(self, preference: Any) -> None:
        """One role for all functions that shift their traffic bit by bit."""
        if not isinstance(preference, Map) or _is_call(preference) or "Role" in preference:
            return
        if to_text(preference.get("Enabled", True)) != "false":
            line = preference.line
            condition = self.function.condition
            self.made.append(
                RawResource("CodeDeployServiceRole", "AWS::IAM::Role", condition, Map(line), line)
            )

    def address(self, url: Any) -> None:
        if not isinstance(url, Map) or _is_call(url):
            return
        settings = _copy(url)
        settings.put("TargetFunctionArn", self.this, url.line)
        self.make("Url", "Lambda::Url", settings)
        if to_text(url.get("AuthType")) != "AWS_IAM":
            settings = _map(
                url.line, FunctionName=self.this, Principal="*", FunctionUrlAuthType="NONE"
            )
            self.make("URLInvokeAllowPublicAccess", "Lambda::Permission", settings)

    def failures(self, config: Any) -> None:
        if not isinstance(config, Map) or _is_call(config):
            return
        settings = _copy(config)
        settings.put("FunctionName", self.this, config.line)
        made = {"SQS": ("Queue", "SQS::Queue"), "SNS": ("Topic", "SNS::Topic")}
        for when in ("OnFailure", "OnSuccess"):
            place = _get(settings, "DestinationConfig", when)
            if (kind := to_text(_get(place, "Type"))) not in made or "Destination" in place:
                continue
            # Without an address, SAM makes the queue or topic itself.
            suffix, made_type = f"{when}{made[kind][0]}", made[kind][1]
            line = place.line
            self.make(suffix, made_type, Map(line))
            target = _map(line, Destination=_call("Ref", self.name + suffix, line))
            both = _copy(settings["DestinationConfig"])
            both.put(when, target, line)
            settings.put("DestinationConfig", both, line)
        self.make("EventInvokeConfig", "Lambda::EventInvokeConfig", settings)

    def trigger(self, event: str, kind: str, settings: Map) -> None:
        """The kinds left out make nothing that a rule looks at."""
        line = settings.line
        target = _call("Fn::GetAtt", f"{self.name}.Arn", line)
        service = CALLERS.get(kind, "events")
        if kind in EVENT_RULES:
            source, key = EVENT_RULES[kind]
            targets = Seq(line)
            targets.add(_map(line, Arn=target), line)
            rule = _map(line, **{key: settings.get(source, ""), "Targets": targets})
            self.make(event, "Events::Rule", rule)
        elif kind == "SNS":
            if to_text(settings.get("SqsSubscription", False)) != "false":
                return  # a queue in between keeps what fails
            topic = settings.get("Topic")
            subscription = _map(line, TopicArn=topic, Protocol="lambda", Endpoint=target)
            self.make(event, "SNS::Subscription", subscription)
        elif kind not in CALLERS:
            return
        self.allow(f"{event}Permission", f"{service}.amazonaws.com", line)


def _policies(value: Any, line: int, in_vpc: bool) -> dict[str, Any]:
    """The settings of the role. A ready-made SAM policy stays as it's written: its content isn't
    known here, so what the role may do is unknown too."""
    names, documents = Seq(line), Seq(line)
    for name in ("AWSLambdaBasicExecutionRole", "AWSLambdaVPCAccessExecutionRole")[: 1 + in_vpc]:
        names.add(f"{MANAGED_POLICY}service-role/{name}", line)
    items = value if isinstance(value, Seq) else [] if value is None else [value]
    lines = value.lines if isinstance(value, Seq) else [line] * len(items)
    for item, at in zip(items, lines, strict=True):
        if isinstance(item, Map) and "Statement" in item:
            documents.add(_map(at, PolicyDocument=item), at)
        elif isinstance(item, str):
            names.add(item if item.startswith("arn:") else MANAGED_POLICY + item, at)
        elif isinstance(item, Map):
            names.add(item, at)
    return {"ManagedPolicyArns": names, "Policies": documents}


def _may_send(target: Any, line: int) -> Map:
    """SAM lets the role send what failed, or the result, to the place that is named for it."""
    actions, statements = Seq(line), Seq(line)
    for action in ("sqs:SendMessage", "sns:Publish", "events:PutEvents", "lambda:InvokeFunction"):
        actions.add(action, line)
    statements.add(_map(line, Effect="Allow", Action=actions, Resource=target), line)
    return _map(line, PolicyDocument=_map(line, Statement=statements))


def _events(properties: Map) -> Iterator[tuple[str, str, Map]]:
    """The name, kind and settings of each trigger. The settings begin at the line of its name."""
    events = properties.get("Events")
    if not isinstance(events, Map):
        return
    for name, event in events.items():
        written = _get(event, "Properties")
        settings = _copy(written) if isinstance(written, Map) else Map(0)
        settings.line = events.lines[name]
        yield name, to_text(_get(event, "Type")) or "", settings


def _bucket_events(raw: RawResource) -> Iterator[tuple[str, Map]]:
    """SAM writes the trigger into the bucket."""
    for _, kind, settings in _events(raw.properties):
        bucket, line = _get(settings.get("Bucket"), "Ref"), settings.line
        if kind == "S3" and isinstance(bucket, str):
            target = _call("Fn::GetAtt", f"{raw.logical_id}.Arn", line)
            item = _map(line, Event=settings.get("Events"), Function=target)
            if raw.condition is not None:
                choice = Seq(line)
                for value in (raw.condition, item, _call("Ref", "AWS::NoValue", line)):
                    choice.add(value, line)
                item = _map(line, **{"Fn::If": choice})
            yield bucket, item


def _notify(bucket: RawResource, items: Seq) -> RawResource:
    line = items.lines[0]
    added = _map(line, NotificationConfiguration=_map(line, LambdaConfigurations=items))
    return _with(bucket, _merge(added, bucket.properties))


# --- small helpers ------------------------------------------------------------------------


def _with(raw: RawResource, properties: Map) -> RawResource:
    waits_for = raw.waits_for | frozenset(references(properties))
    return replace(raw, properties=properties, waits_for=waits_for)


def _is_call(value: Map) -> bool:
    return len(value) == 1 and any(key == "Ref" or key.startswith("Fn::") for key in value)


def _call(function: str, argument: str, line: int) -> Map:
    return _map(line, **{function: argument})


def _map(line: int, **items: Any) -> Map:
    result = Map(line)
    for key, value in items.items():
        result.put(key, value, line)
    return result


def _copy(value: Map) -> Map:
    result = Map(value.line)
    for key, item in value.items():
        result.put(key, item, value.lines[key])
    return result


def _get(value: Any, *path: str) -> Any:
    for step in path:
        value = value.get(step) if isinstance(value, Map) else None
    return value
