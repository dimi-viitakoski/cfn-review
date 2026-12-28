"""What AWS services do with their roles, when one row of the table in `jobs.py` can't say it."""

import re
from collections.abc import Iterator
from typing import Any

from cfn_review.jobs import READ, START, Choice, Job, Path, jobs_by_table, named_in, need_for
from cfn_review.lambdas import Functions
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
from cfn_review.permissions import Need
from cfn_review.uses import mentions

PULLING = ("ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer")
TASKS = "ecs-tasks.amazonaws.com"


def all_jobs(architecture: Architecture) -> Iterator[Job]:
    """Who starts a task of ECS hands it its roles, and needs a right for that too."""
    for job in (*own_jobs(architecture), *jobs_by_table(architecture)):
        roles = any(
            need.target.get(name) is not ABSENT
            for need in job.needs
            if isinstance(need, Need) and need.action == "ecs:RunTask" and need.target
            for name in ("TaskRoleArn", "ExecutionRoleArn")
        )
        yield job._replace(needs=(*job.needs, Need("iam:PassRole"))) if roles else job


def own_jobs(architecture: Architecture) -> Iterator[Job]:
    functions = Functions(architecture)
    yield from _functions(functions)
    yield from _sources(architecture, functions)
    yield from _results(architecture, functions)
    yield from _containers(architecture)
    yield from _batch_servers(architecture)
    yield from _deliveries(architecture)
    yield from _recorders(architecture)
    yield from _workflows(architecture, functions)
    yield from _waiting(architecture)
    yield from _log_writers(architecture)
    yield from _crawlers(architecture)
    yield from _builds(architecture)
    yield from _build_projects(architecture)
    yield from _releases(architecture)
    yield from _apps(architecture)
    yield from _proxies(architecture)
    yield from _backups(architecture)
    yield from _transfers(architecture)
    yield from _apis(architecture)


CARDS = (("Create", ""), ("Describe", "s"), ("Delete", ""))
"""What Lambda does with network interfaces, and the end of the name."""


def _functions(functions: Functions) -> Iterator[Job]:
    for name, function in functions.all.items():
        subnets = function.get("VpcConfig", "SubnetIds")
        inside = isinstance(subnets, Seq) and len(subnets) > 0
        yield Job(
            function,
            ("VpcConfig",) if inside else (),
            function.get("Role"),
            ("Role",),
            "lambda.amazonaws.com",
            f"{name} runs in a VPC, so it needs network interfaces"
            if inside
            else f"{name} runs with this role",
            tuple(Need(f"ec2:{a}NetworkInterface{s}") for a, s in CARDS) if inside else (),
        )


def _sources(architecture: Architecture, functions: Functions) -> Iterator[Job]:
    for mapping in architecture.of_type("AWS::Lambda::EventSourceMapping"):
        source = architecture.resources.get(target_of(mapping.get("EventSourceArn")) or "")
        name = functions.find(mapping.get("FunctionName"))
        if source is None or source.type not in READ or not isinstance(name, str):
            continue
        inside = "/stream/1" if source.type == "AWS::DynamoDB::Table" else ""
        needs = tuple(Need(a, source, inside=inside) for a in READ[source.type])
        text = f"Lambda reads {source.logical_id} with the role of {name}"
        role = functions.all[name].get("Role")
        path: Path = ("EventSourceArn",)
        yield Job(mapping, path, role, path, "lambda.amazonaws.com", text, needs)


def _containers(architecture: Architecture) -> Iterator[Job]:
    for task, place, role_path in _all_containers(architecture):
        needs: list[Need] = []
        reasons: list[str] = []
        image = task.get(*place, "Image")
        repository = _repository(architecture, image)
        if repository is not None or _is_private_image(image):
            needs += [Need(PULLING[0]), *(Need(a, repository) for a in PULLING[1:])]
            reasons.append("fetches its image from Amazon ECR")
        secrets = list(_secrets(architecture, task.get(*place)))
        needs += [need for _, need in secrets]
        if secrets:
            reasons.append(f"reads {' and '.join(dict.fromkeys(name for name, _ in secrets))}")
        if to_text(task.get(*place, "LogConfiguration", "LogDriver")) == "awslogs":
            needs += [Need("logs:CreateLogStream"), Need("logs:PutLogEvents")]
            reasons.append("writes logs")
        if needs:
            text = f"{task.logical_id} {', '.join(reasons)} with its execution role"
            role = task.get(*role_path)
            yield Job(task, place, role, role_path, TASKS, text, tuple(needs))


def _all_containers(architecture: Architecture) -> Iterator[tuple[Resource, Path, Path]]:
    """Each container of ECS and Batch: its place, and where its execution role is."""
    for task in architecture.of_type("AWS::ECS::TaskDefinition"):
        containers = task.get("ContainerDefinitions")
        for number in range(len(containers) if isinstance(containers, Seq) else 0):
            yield task, ("ContainerDefinitions", number), ("ExecutionRoleArn",)
    for job in architecture.of_type("AWS::Batch::JobDefinition"):
        place: Path = ("ContainerProperties",)
        yield job, place, (*place, "ExecutionRoleArn")


def _repository(architecture: Architecture, image: Any) -> Resource | None:
    links = image.links if isinstance(image, Unknown) else (target_of(image),)
    for link in links:
        resource = architecture.resources.get(link or "")
        if resource is not None and resource.type == "AWS::ECR::Repository":
            return resource
    return None


def _is_private_image(image: Any) -> bool:
    text = "?".join(image.pieces) if isinstance(image, Unknown) else to_text(image) or ""
    return ".dkr.ecr." in text


def _secrets(architecture: Architecture, container: Any) -> Iterator[tuple[str, Need]]:
    secrets = container.get("Secrets") if isinstance(container, Map) else None
    for item in secrets if isinstance(secrets, Seq) else ():
        found = _secret(architecture, item.get("ValueFrom") if isinstance(item, Map) else None)
        if found is not None:
            yield found


SECRETS = ("AWS::SecretsManager::Secret", "AWS::RDS::DBInstance", "AWS::RDS::DBCluster")
"""Databases are here for the secret that RDS makes for them."""


def _secret(architecture: Architecture, source: Any) -> tuple[str, Need] | None:
    """What a value names, and the right to read it. Not when it says too little."""
    links = source.links if isinstance(source, Unknown) else (target_of(source),)
    for link in links:
        resource = architecture.resources.get(link or "")
        if resource is not None and resource.type in SECRETS:
            of = "" if resource.type == SECRETS[0] else "the password of "
            return of + resource.logical_id, Need("secretsmanager:GetSecretValue", resource)
        if resource is not None and resource.type == "AWS::SSM::Parameter":
            return resource.logical_id, Need("ssm:GetParameters")
    text = "?".join(source.pieces) if isinstance(source, Unknown) else to_text(source) or ""
    if re.match(r"arn:[^:]*:secretsmanager:", text):
        return "a secret", Need("secretsmanager:GetSecretValue")
    if re.match(r"arn:[^:]*:ssm:|/", text):
        return "a parameter", Need("ssm:GetParameters")
    return None


def _deliveries(architecture: Architecture) -> Iterator[Job]:
    for stream in architecture.of_type("AWS::KinesisFirehose::DeliveryStream"):
        for path, place in _maps(stream.properties, ()):
            role, role_path = place.get("RoleARN", ABSENT), (*path, "RoleARN")
            bucket = architecture.resources.get(target_of(place.get("BucketARN")) or "")
            source = architecture.resources.get(target_of(place.get("KinesisStreamARN")) or "")
            service = "firehose.amazonaws.com"
            if bucket is not None and bucket.type == "AWS::S3::Bucket":
                text = f"{stream.logical_id} writes to {bucket.logical_id} with this role"
                needs = (Need("s3:PutObject", bucket, objects=True),)
                yield Job(stream, (*path, "BucketARN"), role, role_path, service, text, needs)
            if source is not None and source.type == "AWS::Kinesis::Stream":
                text = f"{stream.logical_id} reads {source.logical_id} with this role"
                needs = (Need("kinesis:GetRecords", source),)
                yield Job(
                    stream, (*path, "KinesisStreamARN"), role, role_path, service, text, needs
                )

        for spot, processor in _maps(stream.properties, ()):
            settings = processor.get("Parameters")
            for item in settings if isinstance(settings, Seq) else ():
                if not isinstance(item, Map) or to_text(item.get("ParameterName")) != "LambdaArn":
                    continue
                # The role stands next to `ProcessingConfiguration`, which has the processors.
                beside = spot[:-3]
                for target in named_in(architecture, item.get("ParameterValue")):
                    if target.type == "AWS::Lambda::Function":
                        text = f"{stream.logical_id} changes its data with {target.logical_id}"
                        yield Job(
                            stream,
                            spot,
                            stream.get(*beside, "RoleARN"),
                            (*beside, "RoleARN"),
                            "firehose.amazonaws.com",
                            text,
                            (Need("lambda:InvokeFunction", target),),
                        )


def _maps(value: Any, path: Path) -> Iterator[tuple[Path, Map]]:
    if isinstance(value, Map):
        yield path, value
        for key, child in value.items():
            yield from _maps(child, (*path, key))
    elif isinstance(value, Seq):
        for number, child in enumerate(value):
            yield from _maps(child, (*path, number))


def _recorders(architecture: Architecture) -> Iterator[Job]:
    for recorder in architecture.of_type("AWS::Config::ConfigurationRecorder"):
        for channel in architecture.of_type("AWS::Config::DeliveryChannel"):
            bucket = architecture.resources.get(target_of(channel.get("S3BucketName")) or "")
            if bucket is None or bucket.type != "AWS::S3::Bucket":
                continue
            text = f"{channel.logical_id} makes AWS Config write to {bucket.logical_id}"
            needs = (Need("s3:PutObject", bucket, objects=True),)
            role = recorder.get("RoleARN")
            service = "config.amazonaws.com"
            yield Job(recorder, ("RoleARN",), role, ("RoleARN",), service, text, needs)


TABLE_USES = ("GetItem", "PutItem", "UpdateItem", "DeleteItem", "Query", "Scan")


def _workflows(architecture: Architecture, functions: Functions) -> Iterator[Job]:
    for machine in architecture.of_type("AWS::StepFunctions::StateMachine"):
        for part in ("Definition", "DefinitionString", "DefinitionSubstitutions"):
            for name in dict.fromkeys(mentions(machine.get(part))):
                alias = functions.aliases.get(name)
                target = architecture.resources.get(alias if isinstance(alias, str) else name)
                if target is None:
                    continue
                needs: tuple[Need | Choice, ...]
                if target.type == "AWS::DynamoDB::Table":
                    needs = (tuple(Need(f"dynamodb:{use}", target) for use in TABLE_USES),)
                elif target.type in START and target.type != "AWS::Events::EventBus":
                    needs = tuple(need_for(action, target) for action in START[target.type])
                else:
                    continue
                text = f"{machine.logical_id} works with {name}"
                role, path = machine.get("RoleArn"), ("RoleArn",)
                yield Job(machine, (part,), role, path, "states.amazonaws.com", text, needs)


RULE_RIGHTS = (Need("events:PutTargets"), Need("events:PutRule"), Need("events:DescribeRule"))
WAITS = {
    "batch": RULE_RIGHTS,
    "codebuild": RULE_RIGHTS,
    "ecs": RULE_RIGHTS,
    "states": RULE_RIGHTS,
    "glue": (Need("glue:GetJobRun"),),
    "athena": (Need("athena:GetQueryExecution"),),
}
"""How Step Functions finds out that something is finished, after `.sync` in the definition."""
WAITING = re.compile(r"states:::([a-z]+):(\w+)\.sync")


def _waiting(architecture: Architecture) -> Iterator[Job]:
    for machine in architecture.of_type("AWS::StepFunctions::StateMachine"):
        for part in ("Definition", "DefinitionString"):
            found = (WAITING.findall(text) for text in _texts(machine.get(part)))
            for name, call in dict.fromkeys(pair for pairs in found for pair in pairs):
                if name in WAITS:
                    text = f"{machine.logical_id} waits until {name}:{call} is finished (.sync)"
                    role, path = machine.get("RoleArn"), ("RoleArn",)
                    service = "states.amazonaws.com"
                    yield Job(machine, (part,), role, path, service, text, WAITS[name])


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, (Map, Seq)):
        for item in value.values() if isinstance(value, Map) else value:
            yield from _texts(item)
    elif isinstance(value, Unknown):
        yield "?".join(value.pieces)
    elif text := to_text(value):
        yield text


LOG_WRITERS = (
    ("AWS::Transfer::Server", ("LoggingRole",), "transfer"),
    ("AWS::ApiGateway::Account", ("CloudWatchRoleArn",), "apigateway"),
    ("AWS::RDS::DBInstance", ("MonitoringRoleArn",), "monitoring"),
    ("AWS::StepFunctions::StateMachine", ("RoleArn",), "states"),
)


def _log_writers(architecture: Architecture) -> Iterator[Job]:
    """Services that write to CloudWatch Logs with a role."""
    for kind, path, service in LOG_WRITERS:
        for resource in architecture.of_type(kind):
            role = resource.get(*path)
            place: Path = path
            needs: tuple[Need, ...] = (Need("logs:PutLogEvents"),)
            if service == "states":
                place = ("LoggingConfiguration", "Destinations")
                level = to_text(resource.get("LoggingConfiguration", "Level")) or "OFF"
                if resource.get(*place) is ABSENT or level == "OFF":
                    continue
                needs = (Need("logs:CreateLogDelivery"),)
            if role is not ABSENT:
                text = f"{resource.logical_id} writes logs with this role"
                yield Job(resource, place, role, path, f"{service}.amazonaws.com", text, needs)


def _crawlers(architecture: Architecture) -> Iterator[Job]:
    for crawler in architecture.of_type("AWS::Glue::Crawler"):
        targets = crawler.get("Targets", "S3Targets")
        for number in range(len(targets) if isinstance(targets, Seq) else 0):
            path: Path = ("Targets", "S3Targets", number, "Path")
            for name in mentions(crawler.get(*path)):
                bucket = architecture.resources.get(name)
                if bucket is not None and bucket.type == "AWS::S3::Bucket":
                    text = f"{crawler.logical_id} reads {name} with this role"
                    needs = (Need("s3:GetObject", bucket, objects=True),)
                    role = crawler.get("Role")
                    yield Job(crawler, path, role, ("Role",), "glue.amazonaws.com", text, needs)


def _results(architecture: Architecture, functions: Functions) -> Iterator[Job]:
    """Where Lambda puts an event that failed, or the result."""
    places: list[tuple[Resource, Path, Any]] = [
        (function, ("DeadLetterConfig", "TargetArn"), name)
        for name, function in functions.all.items()
    ]
    for kind in ("AWS::Lambda::EventInvokeConfig", "AWS::Lambda::EventSourceMapping"):
        for config in architecture.of_type(kind):
            name = functions.find(config.get("FunctionName"))
            for when in ("OnFailure", "OnSuccess"):
                places.append((config, ("DestinationConfig", when, "Destination"), name))
    for resource, path, name in places:
        target = architecture.resources.get(target_of(resource.get(*path)) or "")
        if not isinstance(name, str) or target is None or target.type not in START:
            continue
        needs = tuple(need_for(action, target) for action in START[target.type])
        text = f"Lambda sends to {target.logical_id} with the role of {name}"
        role = functions.all[name].get("Role")
        yield Job(resource, path, role, path, "lambda.amazonaws.com", text, needs)


def _batch_servers(architecture: Architecture) -> Iterator[Job]:
    """On servers, the ECS agent joins them and fetches images with the role of the server."""
    images = [
        job.get("ContainerProperties", "Image")
        for job in architecture.of_type("AWS::Batch::JobDefinition")
        if job.get("ContainerProperties", "ExecutionRoleArn") is ABSENT
    ]
    private = [i for i in images if _repository(architecture, i) or _is_private_image(i)]
    for place in architecture.of_type("AWS::Batch::ComputeEnvironment"):
        path: Path = ("ComputeResources", "InstanceRole")
        role = place.get(*path)
        needs = [Need("ecs:RegisterContainerInstance")]
        text = f"the servers of {place.logical_id} join ECS with this role"
        if private:
            needs += [Need(action) for action in PULLING]
            text += " and fetch images from Amazon ECR"
        yield Job(place, path, role, path, "ec2.amazonaws.com", text, tuple(needs))


def _builds(architecture: Architecture) -> Iterator[Job]:
    """In a pipeline, a build works with files in the bucket of the pipeline."""
    projects = {p.logical_id: p for p in architecture.of_type("AWS::CodeBuild::Project")}
    for pipeline in architecture.of_type("AWS::CodePipeline::Pipeline"):
        store = named_in(architecture, pipeline.get("ArtifactStore", "Location"))
        stages = pipeline.get("Stages")
        for number in range(len(stages) if isinstance(stages, Seq) else 0):
            actions = pipeline.get("Stages", number, "Actions")
            for place in range(len(actions) if isinstance(actions, Seq) else 0):
                start: Path = ("Stages", number, "Actions", place)
                path = (*start, "Configuration", "ProjectName")
                for project in named_in(architecture, pipeline.get(*path)):
                    if project.logical_id not in projects:
                        continue
                    name = project.logical_id
                    role_path = _role_of_action(pipeline, start)
                    yield Job(
                        pipeline,
                        path,
                        pipeline.get(*role_path),
                        role_path,
                        "codepipeline.amazonaws.com",
                        f"{pipeline.logical_id} starts {name}",
                        (Need("codebuild:StartBuild", project),),
                    )
                    for bucket in store:
                        needs = []
                        if pipeline.get(*start, "InputArtifacts") is not ABSENT:
                            needs.append(Need("s3:GetObject", bucket, objects=True))
                        if pipeline.get(*start, "OutputArtifacts") is not ABSENT:
                            needs.append(Need("s3:PutObject", bucket, objects=True))
                        yield Job(
                            project,
                            ("Artifacts",),
                            project.get("ServiceRole"),
                            ("ServiceRole",),
                            "codebuild.amazonaws.com",
                            f"{pipeline.logical_id} keeps the files of this build in "
                            f"{bucket.logical_id}",
                            tuple(needs),
                        )


def _role_of_action(pipeline: Resource, action: Path) -> Path:
    own = (*action, "RoleArn")
    return ("RoleArn",) if pipeline.get(*own) is ABSENT else own


def _releases(architecture: Architecture) -> Iterator[Job]:
    """What the other steps of a pipeline do."""
    for pipeline in architecture.of_type("AWS::CodePipeline::Pipeline"):
        for start, action in _maps(pipeline.get("Stages"), ("Stages",)):
            kind = action.get("ActionTypeId", ABSENT)
            if not isinstance(kind, Map) or to_text(kind.get("Owner")) != "AWS":
                continue
            step = f"{to_text(kind.get('Category'))} {to_text(kind.get('Provider'))}"
            needs: tuple[Need, ...] = ()
            place: Path = (*start, "Configuration")
            if step in PIPELINE_FILES:
                name, right = PIPELINE_FILES[step]
                place = (*place, name)
                buckets = named_in(architecture, pipeline.get(*place))
                needs = tuple(
                    Need(right, b, objects=True) for b in buckets if b.type == "AWS::S3::Bucket"
                )
            elif step == "Invoke Lambda":
                place = (*place, "FunctionName")
                functions = named_in(architecture, pipeline.get(*place))
                needs = tuple(
                    Need("lambda:InvokeFunction", f)
                    for f in functions
                    if f.type == "AWS::Lambda::Function"
                )
            elif step == "Deploy CodeDeploy":
                needs = (Need("codedeploy:CreateDeployment"),)
            elif step == "Deploy ECS":
                needs = (Need("ecs:UpdateService"),)
            if needs:
                role_path = _role_of_action(pipeline, start)
                text = f"{pipeline.logical_id} has a step `{step}`"
                service = "codepipeline.amazonaws.com"
                role = pipeline.get(*role_path)
                yield Job(pipeline, place, role, role_path, service, text, needs)


PIPELINE_FILES = {
    "Source S3": ("S3Bucket", "s3:GetObject"),
    "Deploy S3": ("BucketName", "s3:PutObject"),
}


def _build_projects(architecture: Architecture) -> Iterator[Job]:
    """What CodeBuild needs before the build itself starts."""
    for project in architecture.of_type("AWS::CodeBuild::Project"):
        role, role_path = project.get("ServiceRole"), ("ServiceRole",)
        service = "codebuild.amazonaws.com"
        if project.get("VpcConfig", "VpcId") is not ABSENT:
            text = f"{project.logical_id} runs in a VPC, so it needs network interfaces"
            needs = (Need("ec2:CreateNetworkInterface"),)
            yield Job(project, ("VpcConfig",), role, role_path, service, text, needs)
        variables = project.get("Environment", "EnvironmentVariables")
        for number in range(len(variables) if isinstance(variables, Seq) else 0):
            path: Path = ("Environment", "EnvironmentVariables", number)
            kind = to_text(project.get(*path, "Type"))
            if kind == "SECRETS_MANAGER":
                named = _secret(architecture, project.get(*path, "Value"))
                right = Need("secretsmanager:GetSecretValue")
                if named is not None and named[1].action == right.action:
                    right = named[1]
            elif kind == "PARAMETER_STORE":
                right = Need("ssm:GetParameters")
            else:
                continue
            text = f"{project.logical_id} fetches this variable before the build"
            yield Job(project, path, role, role_path, service, text, (right,))


def _apps(architecture: Architecture) -> Iterator[Job]:
    """The servers of Elastic Beanstalk fetch the application from S3 with their own role."""
    for place in architecture.of_type("AWS::ElasticBeanstalk::Environment"):
        version = architecture.resources.get(target_of(place.get("VersionLabel")) or "")
        bucket = version.get("SourceBundle", "S3Bucket") if version else None
        options = place.get("OptionSettings")
        for number in range(len(options) if isinstance(options, Seq) else 0):
            path: Path = ("OptionSettings", number)
            if to_text(place.get(*path, "OptionName")) != "IamInstanceProfile":
                continue
            path = (*path, "Value")
            for target in named_in(architecture, bucket):
                if target.type == "AWS::S3::Bucket":
                    text = f"its servers fetch the application from {target.logical_id}"
                    needs = (Need("s3:GetObject", target, objects=True),)
                    role = place.get(*path)
                    yield Job(place, path, role, path, "ec2.amazonaws.com", text, needs)


def _proxies(architecture: Architecture) -> Iterator[Job]:
    for proxy in architecture.of_type("AWS::RDS::DBProxy"):
        logins = proxy.get("Auth")
        for number in range(len(logins) if isinstance(logins, Seq) else 0):
            path: Path = ("Auth", number, "SecretArn")
            secret = architecture.resources.get(target_of(proxy.get(*path)) or "")
            if secret is not None:
                text = f"{proxy.logical_id} reads the login for the database"
                needs = (Need("secretsmanager:GetSecretValue", secret),)
                role = proxy.get("RoleArn")
                yield Job(proxy, path, role, ("RoleArn",), "rds.amazonaws.com", text, needs)


SAVING = {
    "AWS::EFS::FileSystem": "elasticfilesystem:Backup",
    "AWS::DynamoDB::Table": "dynamodb:CreateBackup",
    "AWS::EC2::Volume": "ec2:CreateSnapshot",
    "AWS::EC2::Instance": "ec2:CreateImage",
    "AWS::RDS::DBInstance": "rds:CreateDBSnapshot",
    "AWS::RDS::DBCluster": "rds:CreateDBClusterSnapshot",
}
TAGS = ("Tags", "FileSystemTags")


def _backups(architecture: Architecture) -> Iterator[Job]:
    """What a plan picks: by name, or by a tag. A wrong value of the tag is another rule's job."""
    for plan in architecture.of_type("AWS::Backup::BackupSelection"):
        path: Path = ("BackupSelection", "IamRoleArn")
        tags = plan.get("BackupSelection", "ListOfTags")
        keys = {
            to_text(tag.get("ConditionKey", ABSENT))
            for tag in (tags if isinstance(tags, Seq) else ())
            if isinstance(tag, Map)
        }
        chosen = set(mentions(plan.get("BackupSelection", "Resources")))
        picked = [
            resource
            for resource in architecture.of_type(*SAVING)
            if resource.logical_id in chosen or keys & set(tags_of(resource))
        ]
        role, service = plan.get(*path), "backup.amazonaws.com"
        for kind in sorted({resource.type for resource in picked}):
            text = f"{plan.logical_id} saves an {kind} with this role"
            yield Job(plan, path, role, path, service, text, (Need(SAVING[kind]),))
        for table in picked:
            if table.type == "AWS::DynamoDB::Table":
                text = f"{plan.logical_id} saves {table.logical_id} with this role"
                needs = (Need(SAVING[table.type], table),)
                yield Job(plan, path, role, path, service, text, needs)


def tags_of(resource: Resource) -> dict[str, Any]:
    """The tags of a resource, however its type writes them."""
    for name in TAGS:
        tags = resource.get(name)
        if isinstance(tags, Map):
            return dict(tags)
        if isinstance(tags, Seq):
            return {
                key: tag.get("Value", ABSENT)
                for tag in tags
                if isinstance(tag, Map) and (key := to_text(tag.get("Key", ABSENT)))
            }
    return {}


def _transfers(architecture: Architecture) -> Iterator[Job]:
    """Where somebody lands after the login has to be a folder that the role may use."""
    for user in architecture.of_type("AWS::Transfer::User"):
        places: list[Path] = [("HomeDirectory",)]
        folders = user.get("HomeDirectoryMappings")
        for number in range(len(folders) if isinstance(folders, Seq) else 0):
            places.append(("HomeDirectoryMappings", number, "Target"))
        for path in places:
            found = _folder(architecture, user.get(*path))
            if found is not None:
                bucket, folder = found
                either: Choice = tuple(
                    Need(action, bucket, objects=True, inside=folder)
                    for action in ("s3:GetObject", "s3:PutObject")
                )
                where = f"{bucket.logical_id}, in `{folder or '/'}`"
                text = f"{user.logical_id} works in {where}"
                role = user.get("Role")
                yield Job(user, path, role, ("Role",), "transfer.amazonaws.com", text, (either,))


def _folder(architecture: Architecture, value: Any) -> tuple[Resource, str] | None:
    """The bucket and folder of `/bucket/folder`."""
    if isinstance(value, Unknown):
        if len(value.links) != 1 or value.pieces[0] != "/":
            return None
        bucket = architecture.resources.get(value.links[0] or "")
        folder = value.pieces[1].strip("/")
    else:
        name, _, folder = (to_text(value) or "").strip("/").partition("/")
        named = architecture.of_type("AWS::S3::Bucket")
        bucket = next((b for b in named if name and to_text(b.get("BucketName")) == name), None)
    if bucket is None or bucket.type != "AWS::S3::Bucket" or "${" in folder:
        return None
    return bucket, f"{folder}/" if folder else ""


API_ACTION = re.compile(r":apigateway:[^:]*:([a-z0-9-]+):action/(\w+)")
HTTP_API = {"SQS": "sqs", "EventBridge": "events", "StepFunctions": "states", "Kinesis": "kinesis"}


def _apis(architecture: Architecture) -> Iterator[Job]:
    """An API that calls another service itself, without a function in between."""
    service = "apigateway.amazonaws.com"
    for method in architecture.of_type("AWS::ApiGateway::Method"):
        path: Path = ("Integration", "Credentials")
        address = method.get("Integration", "Uri")
        text = "x".join(address.pieces) if isinstance(address, Unknown) else to_text(address) or ""
        found = API_ACTION.search(text)
        if ":sqs:path/" in text:
            action = "sqs:SendMessage"
        elif found and found[1] in ("dynamodb", "states", "sns", "sqs", "kinesis", "events"):
            action = f"{found[1]}:{found[2]}"
        else:
            continue
        does = f"{method.logical_id} calls {action} by itself"
        yield Job(method, path, method.get(*path), path, service, does, (Need(action),))
    for link in architecture.of_type("AWS::ApiGatewayV2::Integration"):
        name, _, action = (to_text(link.get("IntegrationSubtype")) or "").partition("-")
        if name in HTTP_API and action:
            path = ("CredentialsArn",)
            needs = (Need(f"{HTTP_API[name]}:{action}"),)
            does = f"{link.logical_id} calls {name} by itself"
            yield Job(link, path, link.get(*path), path, service, does, needs)
