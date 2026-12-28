"""Whether a role may do something: yes, no or unknown. Shared by the rules about permissions.

`may(architecture, Need(...), role)` follows the way AWS decides: something must allow it, nothing
may deny it. It looks at the role's own policies, those attached to it, and the policy of the
resource itself. A "no" means that nothing in the template can allow it, and that nothing outside
the template is known to use the role. A "yes" means that a policy is written for it: a condition in
an Allow is taken as met, because it usually names the account or the way in.
"""

import re
from collections.abc import Iterator
from typing import Any, NamedTuple

from cfn_review.managed import MANAGED
from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    AttributeRef,
    Map,
    Resource,
    ResourceRef,
    Seq,
    Unknown,
    all_of,
    any_of,
    negate,
    target_of,
    to_text,
)
from cfn_review.resolve import name_with_gaps
from cfn_review.statements import AS_TEXT, has_effect, is_text, part, statements_of
from cfn_review.uses import name_is_passed_on
from cfn_review.wildcard import in_order

Path = tuple[str | int, ...]
GAP = "\0"
"""Stands for a part of an ARN that isn't known."""
VARIABLE = re.compile(r"\$\{[^{}]*\}")
"""A part that IAM fills in with each request, such as `${transfer:HomeFolder}`."""

ATTACHED = {
    "AWS::IAM::Policy": "Roles",
    "AWS::IAM::ManagedPolicy": "Roles",
    "AWS::IAM::RolePolicy": "RoleName",
}

NAMES = {
    "AWS::S3::Bucket": ("BucketName", ""),
    "AWS::Lambda::Function": ("FunctionName", "function:"),
    "AWS::SQS::Queue": ("QueueName", ""),
    "AWS::SNS::Topic": ("TopicName", ""),
    "AWS::DynamoDB::Table": ("TableName", "table/"),
    "AWS::Kinesis::Stream": ("Name", "stream/"),
    "AWS::ECR::Repository": ("RepositoryName", "repository/"),
    "AWS::SecretsManager::Secret": ("Name", "secret:"),
    "AWS::KMS::Key": ("", "key/"),
    "AWS::StepFunctions::StateMachine": ("StateMachineName", "stateMachine:"),
    "AWS::Events::Rule": ("Name", "rule/"),
    "AWS::CloudTrail::Trail": ("TrailName", "trail/"),
    "AWS::CloudFront::Distribution": ("", "distribution/"),
    "AWS::Logs::LogGroup": ("LogGroupName", "log-group:"),
    "AWS::Events::EventBus": ("Name", "event-bus/"),
    "AWS::KinesisFirehose::DeliveryStream": ("DeliveryStreamName", "deliverystream/"),
    "AWS::Batch::JobQueue": ("JobQueueName", "job-queue/"),
    "AWS::CodeBuild::Project": ("Name", "project/"),
    "AWS::CodePipeline::Pipeline": ("Name", ""),
    "AWS::Glue::Job": ("Name", "job/"),
    "AWS::OpenSearchService::Domain": ("DomainName", "domain/"),
    "AWS::Elasticsearch::Domain": ("DomainName", "domain/"),
}
"""Where each type has its name, and what stands before it in the ARN."""

REF_IS_ARN = (
    "AWS::SNS::Topic",
    "AWS::SecretsManager::Secret",
    "AWS::StepFunctions::StateMachine",
    "AWS::Batch::JobQueue",
    "AWS::ECS::TaskDefinition",
)
IN_IAM = {
    "certificatemanager": "acm",
    "efs": "elasticfilesystem",
    "elasticloadbalancingv2": "elasticloadbalancing",
    "elasticsearch": "es",
    "kinesisfirehose": "firehose",
    "opensearchservice": "es",
    "stepfunctions": "states",
}
"""Services with another name in IAM actions than in the types of CloudFormation."""
ONLY_FOR_ALL = ("ecr:GetAuthorizationToken",)
"""Actions that work only with `Resource: "*"`."""
RESOURCE_POLICIES = {
    "AWS::S3::Bucket": (("AWS::S3::BucketPolicy", "Bucket"),),
    "AWS::SQS::Queue": (
        ("AWS::SQS::QueuePolicy", "Queues"),
        ("AWS::SQS::QueueInlinePolicy", "Queue"),
    ),
    "AWS::SNS::Topic": (
        ("AWS::SNS::TopicPolicy", "Topics"),
        ("AWS::SNS::TopicInlinePolicy", "TopicArn"),
    ),
}
OWN_POLICIES = {
    "AWS::ECR::Repository": "RepositoryPolicyText",
    "AWS::DynamoDB::Table": "ResourcePolicy",
    "AWS::OpenSearchService::Domain": "AccessPolicies",
    "AWS::Elasticsearch::Domain": "AccessPolicies",
}


class Need(NamedTuple):
    """One thing that somebody has to be allowed to do."""

    action: str
    target: Resource | None = None
    """The resource in the template that it's about. None for an action that isn't about one."""
    objects: bool = False
    """About the files in a bucket, not the bucket itself."""
    inside: str = ""
    """The end of the ARN, for something inside the resource, such as the stream of a table. For
    a bucket: the start of the file names. Without it, a policy for some of the files is enough."""


# --- the policies of a role ----------------------------------------------------------------


class Policy(NamedTuple):
    """One policy of a role, with its text in the template, or a value that names one."""

    resource: Resource
    path: Path
    named: Any = None
    """An ARN from `ManagedPolicyArns`, when the policy itself isn't in the template."""


def role_of(architecture: Architecture, value: Any) -> Resource | None:
    """A role in the template, given itself or in an instance profile."""
    resource = architecture.resources.get(target_of(value) or "")
    if resource is not None and resource.type == "AWS::IAM::InstanceProfile":
        resource = architecture.resources.get(target_of(resource.get("Roles", 0)) or "")
    return resource if resource is not None and resource.type == "AWS::IAM::Role" else None


def policies_of(architecture: Architecture, role: Resource) -> list[Policy]:
    return architecture.once(
        f"policies of {role.logical_id}", lambda: list(_policies_of(architecture, role))
    )


def _policies_of(architecture: Architecture, role: Resource) -> Iterator[Policy]:
    managed = role.get("ManagedPolicyArns")
    for number, item in enumerate(managed if isinstance(managed, Seq) else ()):
        policy = architecture.resources.get(target_of(item) or "")
        if policy is not None and policy.type == "AWS::IAM::ManagedPolicy":
            yield Policy(policy, ())
        else:
            yield Policy(role, ("ManagedPolicyArns", number), item)
    inline = role.get("Policies")
    for number in range(len(inline) if isinstance(inline, Seq) else 0):
        yield Policy(role, ("Policies", number))
    attached = architecture.once("attached policies", lambda: _attached(architecture))
    for policy in attached.get(role.logical_id, ()):
        yield Policy(policy, ())


def _attached(architecture: Architecture) -> dict[str, list[Resource]]:
    """For each role, the policies that name it themselves."""
    found: dict[str, list[Resource]] = {}
    for policy in architecture.of_type(*ATTACHED):
        links = map(target_of, _listed(policy.get(ATTACHED[policy.type])))
        for name in dict.fromkeys(link for link in links if link):
            found.setdefault(name, []).append(policy)
    return found


def _doubts(architecture: Architecture, role: Resource) -> list[Unknown]:
    return architecture.once(
        f"doubts about {role.logical_id}", lambda: list(_find_doubts(architecture, role))
    )


def _find_doubts(architecture: Architecture, role: Resource) -> Iterator[Unknown]:
    """Reasons why the role may have more policies than the template shows."""
    if architecture.generated:
        yield Unknown("some resources are generated at deploy time")
    if name_is_passed_on(architecture, role.logical_id):
        yield Unknown(f"something outside the template may add a policy to {role.logical_id}")
    for name in ("ManagedPolicyArns", "Policies"):
        if isinstance(value := role.get(name), Unknown):
            yield value
    for policy in architecture.of_type(*ATTACHED):
        for item in _listed(policy.get(ATTACHED[policy.type])):
            if isinstance(item, Unknown) or (to_text(item) and _may_be_named(role, item)):
                yield Unknown(f"{policy.logical_id} may belong to {role.logical_id}")


def _may_be_named(role: Resource, text: Any) -> bool:
    name = role.get("RoleName")
    return isinstance(name, Unknown) or to_text(name) == to_text(text)


# --- the answer ----------------------------------------------------------------------------


def may(architecture: Architecture, role: Resource, need: Need) -> Answer:
    own = _by_role(architecture, role, need)
    target = need.target
    if target is not None and target.type == "AWS::KMS::Key":
        return _with_key(target, role, need, own)
    return any_of([own, *_by_resource(architecture, role, need)])


def _by_role(architecture: Architecture, role: Resource, need: Need) -> Answer:
    allowed: list[Answer] = [*_doubts(architecture, role)]
    denied: list[Answer] = []
    for policy in policies_of(architecture, role):
        if policy.named is not None:
            allowed.append(_managed(architecture, policy.named, need))
            continue
        for _, statement in statements_of(policy.resource, policy.path):
            fits = all_of([policy.resource.exists, _fits(architecture, statement, need)])
            allowed.append(all_of([has_effect(statement, "Allow"), fits]))
            denied.append(all_of([has_effect(statement, "Deny"), fits, _always(statement)]))
    limit = role.get("PermissionsBoundary")
    unlimited = limit is ABSENT or Unknown("a permissions boundary may limit the role")
    return all_of([any_of(allowed), negate(any_of(denied)), unlimited])


def managed_name(value: Any) -> str | Unknown:
    """`AmazonS3FullAccess` for the ARN of a policy made by AWS, else a reason or an empty text."""
    text = to_text(value)
    if isinstance(value, Unknown):  # often only the partition: `arn:${AWS::Partition}:iam::...`
        text = value.pieces[-1] if value.pieces else ""
        if not text or "::aws:policy/" not in text:
            return value
    return text.rsplit("/", 1)[-1] if text and "::aws:policy/" in text else ""


def _managed(architecture: Architecture, value: Any, need: Need) -> Answer:
    name = managed_name(value)
    if isinstance(name, Unknown):
        return name
    if name not in MANAGED:
        return Unknown(f"what the policy {name or 'it names'} allows is not known")
    return any_of(
        all_of(
            [
                any(_matches(a, need.action) for a in grant.actions),
                _covers(architecture, grant.resource, need),
            ]
        )
        for grant in MANAGED[name]
    )


def _fits(architecture: Architecture, statement: Any, need: Need) -> Answer:
    """Whether a statement is about this need, whatever it says: allow or deny."""
    if isinstance(statement, Unknown):
        return statement
    return all_of(
        [names_action(statement, need.action), _names_target(architecture, statement, need)]
    )


def _always(statement: Any) -> Answer:
    condition = part(statement, "Condition")
    return condition is ABSENT or Unknown("a condition decides whether the policy applies")


def names_action(statement: Any, action: str) -> Answer:
    but = part(statement, "NotAction")
    if but is not ABSENT:
        return negate(any_of(_is_action(item, action) for item in _listed(but)))
    return any_of(_is_action(item, action) for item in _listed(part(statement, "Action")))


def _is_action(item: Any, action: str) -> Answer:
    if isinstance(item, Unknown):
        return item
    return _matches(to_text(item) or "", action)


def _names_target(architecture: Architecture, statement: Any, need: Need) -> Answer:
    but = part(statement, "NotResource")
    if but is not ABSENT:
        return negate(any_of(_covers(architecture, item, need) for item in _listed(but)))
    return any_of(
        _covers(architecture, item, need) for item in _listed(part(statement, "Resource"))
    )


# --- does this ARN mean that resource? -----------------------------------------------------


def _covers(architecture: Architecture, value: Any, need: Need) -> Answer:
    """Whether a `Resource` in a policy includes what the need is about."""
    if to_text(value) == "*":
        return True
    target = need.target
    if isinstance(value, (ResourceRef, AttributeRef)):
        if target is None:
            return need.action not in ONLY_FOR_ALL and _is_own_kind(architecture, value, need)
        return _is_link_to(value, need, target)
    if isinstance(value, Unknown):
        if not value.pieces:
            return value
        text = GAP.join(value.pieces)
        if target is not None and _has_its_name(value, need, target):
            return True
        if target is not None and target.logical_id in value.links:
            return _is_text_around(value, need, target)
        if target is not None and _is_about_another(architecture, value):
            return False
    else:
        text = to_text(value) or ""
    if target is None:
        return _may_include_all(text, need)
    return _by_text(text, need, target)


def _has_its_name(value: Unknown, need: Need, target: Resource) -> bool:
    """Whether it's the same `${App}-logs-${AWS::Region}` as in the name of the resource."""
    key, _ = NAMES.get(target.type, ("", ""))
    name = target.get(key) if key else None
    own, text = name_with_gaps(name), name_with_gaps(value)
    if not isinstance(name, Unknown) or own is None or text is None or own not in text:
        return False
    return _by_text(VARIABLE.sub(GAP, text.replace(own, "\1")), need, target) is True


def _may_include_all(text: str, need: Need) -> Answer:
    """For an action without a known target, a policy for some resources gets the benefit."""
    service = [*text.split(":", 5), "", ""][2]
    if need.action in ONLY_FOR_ALL:
        return False
    if GAP in service or not service:
        return Unknown("which resource the policy means is not known")
    return service == need.action.split(":")[0]


def _is_own_kind(architecture: Architecture, link: ResourceRef | AttributeRef, need: Need) -> bool:
    """A log group for a `logs:` action, a repository for an `ecr:` one."""
    kind = architecture.resources[link.logical_id].type.split("::")[1].lower()
    return IN_IAM.get(kind, kind) == need.action.split(":")[0]


def _is_link_to(link: ResourceRef | AttributeRef, need: Need, target: Resource) -> Answer:
    if link.logical_id != target.logical_id:
        return False
    is_arn = isinstance(link, AttributeRef) or target.type in REF_IS_ARN
    if not is_arn:
        return Unknown("a policy needs an ARN here, not a name")
    if need.inside and link.attribute == "StreamArn":  # type: ignore[union-attr]
        return True
    if target.type == "AWS::Logs::LogGroup":
        return True  # its ARN ends in `:*`, which includes the streams
    return not (need.objects or need.inside)  # the bucket itself, not the files in it


def _is_about_another(architecture: Architecture, value: Unknown) -> bool:
    """`${Others.Arn}/*`: the name of another resource, with nothing added to the name itself."""
    return any(
        link in architecture.resources
        and architecture.resources[link].type in NAMES
        and value.pieces[number + 1][:1] in ("", "/", ":")
        for number, link in enumerate(value.links)
        if link
    )


def _is_text_around(value: Unknown, need: Need, target: Resource) -> Answer:
    end = "".join(value.pieces[value.links.index(target.logical_id) + 1 :])
    if target.type == "AWS::S3::Bucket":
        key = GAP.join(value.pieces[value.links.index(target.logical_id) + 1 :])
        if need.objects:
            return _includes_files(key.partition("/")[2], need) if "/" in key else "*" in key
        return not end.startswith("/")
    return _matches(end, need.inside) or Unknown("the policy names only a part of it")


def _includes_files(pattern: str, need: Need) -> bool:
    """Whether a policy for `pattern` includes files that start with what the need says."""
    folder, found, _ = pattern.partition("AWSLogs/")  # after it comes an account or organization
    pattern = (folder + "AWSLogs/*" if found else pattern).replace(GAP, "*")
    return not need.inside or any(_matches(pattern, need.inside + end) for end in ("", "\1"))


def _by_text(text: str, need: Need, target: Resource) -> Answer:
    parts = text.split(":", 5)
    if len(parts) < 6 or parts[0] != "arn":
        return Unknown("which resource the policy means is not known")
    if GAP not in parts[2] and parts[2] != need.action.split(":")[0]:
        return False
    key, before = NAMES.get(target.type, ("", ""))
    wanted = VARIABLE.sub(GAP, parts[5])
    if target.type == "AWS::S3::Bucket":
        wanted, slash, files = wanted.partition("/")
        if need.objects and slash and not _includes_files(files, need):
            return False
        need = need._replace(inside="")
        if need.objects and not slash and not wanted.endswith("*"):
            return False
        if not need.objects and slash:
            return False
    name = to_text(target.get(key)) if key else None
    if name is None:  # only a policy for all of them certainly includes it
        return _matches(wanted, f"{before}\1{need.inside}") or Unknown(
            "its name is made at deploy time"
        )
    if target.type == "AWS::SecretsManager::Secret":
        name += "-??????"
    if GAP not in wanted:
        return _matches(wanted, before + name + need.inside)
    if not _matches(wanted.replace(GAP, "*"), before + name + need.inside):
        return False
    return Unknown("which resource the policy means is not known")


def _matches(pattern: str, text: str) -> bool:
    """As IAM compares: `*` is any text, `?` any character. Upper and lower case count as
    the same here, although IAM tells them apart in names."""
    return in_order(pattern.split("*"), text, any_case=True, joker="?")


# --- the resource's own policy -------------------------------------------------------------


def _by_resource(architecture: Architecture, role: Resource, need: Need) -> Iterator[Answer]:
    if need.target is None:
        return
    for policy in policies_on(architecture, need.target):
        for _, statement in statements_of(policy):
            fits = [
                has_effect(statement, "Allow"),
                _names_role(part(statement, "Principal"), role),
                names_action(statement, need.action),
            ]
            yield all_of([policy.exists, *fits])
    if need.target.get(OWN_POLICIES.get(need.target.type, "")) is not ABSENT:
        yield Unknown(f"the policy of {need.target.logical_id} itself may allow it")


def policies_on(architecture: Architecture, target: Resource) -> Iterator[Resource]:
    """The bucket, queue and topic policies that are for this resource, or may be."""
    for type_name, key in RESOURCE_POLICIES.get(target.type, ()):
        for policy in architecture.of_type(type_name):
            for item in _listed(policy.get(key)):
                if isinstance(item, Unknown) or target_of(item) == target.logical_id:
                    yield policy
                    break


def has_unread_policies(role: Resource) -> bool:
    """Whether a condition or a parameter hides what the role's own policies say."""
    return _hides(role.get("Policies"))


def _hides(value: Any) -> bool:
    if isinstance(value, Unknown):
        return not any(value.links)
    if isinstance(value, Map):
        return any(_hides(item) for key, item in value.items() if key != "PolicyName")
    return isinstance(value, Seq) and any(_hides(item) for item in value)


def asks_for(
    architecture: Architecture, role: Resource, need: Need
) -> Iterator[tuple[Resource, Path]]:
    """The statements in the role's policies that allow this and name the resource itself.

    A statement for everything (`"*"`) says little about what the role is really used for.
    """
    naming = statements_by_target(architecture, role)
    for policy, path, statement in naming.get(need.target.logical_id if need.target else "", ()):
        fits = [
            policy.exists,
            has_effect(statement, "Allow"),
            names_action(statement, need.action),
            _names_target(architecture, statement, need),
        ]
        if all_of(fits) is True:
            yield policy, path


def statements_by_target(
    architecture: Architecture, role: Resource
) -> dict[str, list[tuple[Resource, Path, Any]]]:
    """For each resource, the statements of the role that name it."""
    return architecture.once(
        f"what {role.logical_id} names", lambda: _statements_by_target(architecture, role)
    )


def _statements_by_target(
    architecture: Architecture, role: Resource
) -> dict[str, list[tuple[Resource, Path, Any]]]:
    found: dict[str, list[tuple[Resource, Path, Any]]] = {}
    for policy in policies_of(architecture, role):
        if policy.named is not None:
            continue
        for path, statement in statements_of(policy.resource, policy.path):
            links = [link for item in _listed(part(statement, "Resource")) for link in _links(item)]
            for name in dict.fromkeys(link for link in links if link):
                found.setdefault(name, []).append((policy.resource, path, statement))
    return found


def _links(value: Any) -> tuple[str | None, ...]:
    return value.links if isinstance(value, Unknown) else (target_of(value),)


def key_of(architecture: Architecture, value: Any) -> Resource | None:
    """The key in the template that a setting names, also by an alias."""
    key = architecture.resources.get(target_of(value) or "")
    if key is not None and key.type == "AWS::KMS::Alias":
        key = architecture.resources.get(target_of(key.get("TargetKeyId")) or "")
    return key if key is not None and key.type == "AWS::KMS::Key" else None


def _with_key(key: Resource, role: Resource, need: Need, own: Answer) -> Answer:
    """A key's policy decides: it names the role, or it leaves it to the policies of the account."""
    policy = key.get("KeyPolicy")
    if policy is ABSENT:
        return own  # the default policy leaves it to the account
    if is_text(policy):
        return AS_TEXT
    if isinstance(policy, Unknown):
        return policy
    direct: list[Answer] = []
    left: list[Answer] = []
    for statement in _listed(part(policy, "Statement")):
        fits = all_of(
            [
                has_effect(statement, "Allow"),
                names_action(statement, need.action),
            ]
        )
        principal = part(statement, "Principal")
        direct.append(all_of([fits, _names_role(principal, role)]))
        left.append(all_of([fits, _names_account(principal)]))
    return any_of([*direct, all_of([any_of(left), own])])


def _names_role(principal: Any, role: Resource) -> Answer:
    return any_of(_is_role(item, role) for item in _accounts(principal))


def _is_role(item: Any, role: Resource) -> Answer:
    if target := target_of(item):
        return target == role.logical_id
    text = GAP.join(item.pieces) if isinstance(item, Unknown) else to_text(item) or ""
    if text == "*":
        return True
    if text.endswith(":root") or re.fullmatch(r"[0-9]{12}", text):
        return False  # the account, which leaves it to the role's own policies
    if ":role/" in text and GAP not in text.partition(":role/")[2]:
        name = role.get("RoleName")
        if to_text(name) is not None:
            return text.rsplit("/", 1)[-1] == to_text(name)
    return item if isinstance(item, Unknown) else Unknown("which role is meant is not known")


def _names_account(principal: Any) -> Answer:
    answers: list[Answer] = []
    for item in _accounts(principal):
        text = GAP.join(item.pieces) if isinstance(item, Unknown) else to_text(item) or ""
        if isinstance(item, Unknown) and not item.pieces:
            answers.append(item)  # an account number alone, such as `!Ref AWS::AccountId`
        else:
            answers.append(text.endswith(":root") or bool(re.fullmatch(r"[0-9]{12}|\*", text)))
    return any_of(answers)


def _accounts(principal: Any) -> tuple[Any, ...]:
    """The accounts and roles that a `Principal` names, without the AWS services."""
    if isinstance(principal, Unknown) or to_text(principal) is not None:
        return (principal,)
    return _listed(part(principal, "AWS"))


# --- who may use a role --------------------------------------------------------------------


def lets_in(role: Resource, service: str) -> Answer:
    """Whether an AWS service such as `lambda.amazonaws.com` may work with this role."""
    policy = role.get("AssumeRolePolicyDocument")
    if isinstance(policy, Unknown):
        return policy
    if is_text(policy):
        return AS_TEXT
    if policy is ABSENT:
        return True  # made by SAM, or incomplete, which cfn-lint reports
    answers = []
    for statement in _listed(part(policy, "Statement")):
        principal = part(statement, "Principal")
        named = principal if isinstance(principal, Unknown) else part(principal, "Service")
        who = [_is_service(item, service) for item in _listed(named)]
        if any(to_text(item) == "*" for item in _accounts(principal)):
            who.append(_always(statement))  # everyone, which includes the services
        answers.append(
            all_of(
                [
                    has_effect(statement, "Allow"),
                    names_action(statement, "sts:AssumeRole"),
                    any_of(who),
                ]
            )
        )
    return any_of(answers)


def is_about(architecture: Architecture, statement: Any, target: Resource) -> Answer:
    """Whether a statement in a resource's own policy means that resource, or anything in it."""
    service = target.type.split("::")[1].lower()
    whole = Need(f"{service}:*", target)
    return any_of(
        _names_target(architecture, statement, need)
        for need in (whole, whole._replace(objects=True))
    )


def strays(architecture: Architecture) -> Iterator[tuple[Resource, Path, list[Resource]]]:
    """Statements in a bucket, queue or topic policy that are about none of its resources: the
    policy, the place in it, and what the policy is attached to."""
    for kind, types in RESOURCE_POLICIES.items():
        for type_name, key in types:
            for policy in architecture.of_type(type_name):
                targets = _attached_to(architecture, policy.get(key), kind)
                for path, statement in statements_of(policy) if targets else ():
                    about = any_of(is_about(architecture, statement, t) for t in targets)
                    if all_of([policy.exists, negate(about)]) is True:
                        yield policy, path, targets


def _attached_to(architecture: Architecture, value: Any, kind: str) -> list[Resource]:
    """What a policy is for, or nothing when a part of it isn't known."""
    found = []
    for item in _listed(value):
        target = architecture.resources.get(target_of(item) or "")
        if target is None or target.type != kind:
            return []
        found.append(target)
    return found


def comes_from(architecture: Architecture, statement: Any, source: Resource) -> bool:
    """Whether `aws:SourceArn` in a statement leaves room for this sender. Only a certain no is a
    no: names are often put together from parts that are known only after deployment."""
    condition = part(statement, "Condition")
    answers: list[Answer] = []
    for test, keys in condition.items() if isinstance(condition, Map) else ():
        if "Not" in test or not isinstance(keys, Map):
            continue
        for key, value in keys.items():
            if key.lower() == "aws:sourcearn":
                need = Need(f"{source.type.split('::')[1].lower()}:*", source)
                answers.append(any_of(_covers(architecture, v, need) for v in _listed(value)))
    return all_of(answers) is not False


def names_service(statement: Any, service: str) -> Answer:
    """Whether a statement in a resource's policy is about this AWS service."""
    principal = part(statement, "Principal")
    if isinstance(principal, Unknown):
        return principal
    if to_text(principal) == "*":
        return True
    everyone = any(to_text(item) == "*" for item in _listed(part(principal, "AWS")))
    return everyone or any_of(
        _is_service(item, service) for item in _listed(part(principal, "Service"))
    )


def service_may(
    architecture: Architecture, service: str, need: Need, source: Resource | None = None
) -> Answer:
    """Whether the resource's own policy lets an AWS service do this, for this sender if given.

    A condition is taken as met: it usually names the account or the sender. So a "no" is certain,
    and a "yes" means that the policy at least tries.
    """
    if need.target is None:
        return False
    if architecture.generated:
        return Unknown("some resources are generated at deploy time")
    answers: list[Answer] = []
    for policy in policies_on(architecture, need.target):
        if isinstance(policy.get("PolicyDocument"), Unknown):
            answers.append(policy.get("PolicyDocument"))
        for _, statement in statements_of(policy):
            fits = [
                has_effect(statement, "Allow"),
                names_service(statement, service),
                names_action(statement, need.action),
                _names_target(architecture, statement, need),
                source is None or comes_from(architecture, statement, source),
            ]
            answers.append(all_of([policy.exists, *fits]))
    return any_of(answers)


def _is_service(item: Any, service: str) -> Answer:
    if isinstance(item, Unknown):
        # `states.${AWS::Region}.amazonaws.com` means the same service.
        start = item.pieces[0].split(".")[0] if item.pieces else ""
        return start == service.split(".")[0] if start else item
    first, *rest = (to_text(item) or "").split(".")
    return first == service.split(".")[0] and "amazonaws" in rest


def _listed(value: Any) -> tuple[Any, ...]:
    if value is ABSENT:
        return ()
    return tuple(value) if isinstance(value, Seq) else (value,)


def key_lets_in(key: Resource, service: str, action: str) -> Answer:
    """Whether the policy of a key lets an AWS service use it. The default policy never does."""
    policy = key.get("KeyPolicy")
    if policy is ABSENT:
        return False
    if isinstance(policy, Unknown) or is_text(policy):
        return AS_TEXT if is_text(policy) else policy
    return any_of(
        all_of(
            [
                has_effect(statement, "Allow"),
                names_service(statement, service),
                names_action(statement, action),
            ]
        )
        for statement in _listed(part(policy, "Statement"))
    )


FILE_ACTIONS = (
    "s3:GetObject",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:GetObjectVersion",
    "s3:GetObjectTagging",
    "s3:PutObjectTagging",
    "s3:PutObjectAcl",
)


def misplaced(
    architecture: Architecture, role: Resource
) -> Iterator[tuple[Resource, Path, Need, Resource]]:
    """Statements for the files in a bucket that name only the bucket, or the other way around:
    the policy, the place in it, what doesn't work, and the bucket."""
    for policy in policies_of(architecture, role):
        if policy.named is not None:
            continue
        for path, statement in statements_of(policy.resource, policy.path):
            named = [_bucket(architecture, item) for item in _listed(part(statement, "Resource"))]
            buckets = {b.logical_id: b for b in named if b is not None}
            if not buckets or None in named or has_effect(statement, "Allow") is not True:
                continue
            written = {to_text(a) for a in _listed(part(statement, "Action"))}
            for action in (*FILE_ACTIONS, "s3:ListBucket"):
                if not written & {action, "s3:*"}:
                    continue
                needs = [Need(action, b, objects=action in FILE_ACTIONS) for b in buckets.values()]
                if all(_names_target(architecture, statement, n) is False for n in needs):
                    for need, bucket in zip(needs, buckets.values(), strict=True):
                        yield policy.resource, path, need, bucket


def _bucket(architecture: Architecture, value: Any) -> Resource | None:
    found = [architecture.resources.get(link or "") for link in _links(value) if link]
    first = found[0] if len(found) == 1 else None
    return first if first is not None and first.type == "AWS::S3::Bucket" else None
