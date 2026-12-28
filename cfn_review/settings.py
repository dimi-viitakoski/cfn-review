"""Rules about one setting, as a table. Each row becomes a rule of its own.

They come from the controls of AWS Security Hub that a template can show, without those that
checkov or cfn-lint already report. A new row needs no code, only templates in tests/rules/.
Severities follow docs/CONTRIBUTING.md, so they can be lower than AWS's: a setting that needs a
second mistake before it does harm is medium at most.
"""

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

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
    as_bool,
    as_int,
    negate,
    to_text,
)

Path = tuple[str | int, ...]
HUB = "https://docs.aws.amazon.com/securityhub/latest/userguide/"


@dataclass(frozen=True)
class Setting:
    id: str
    title: str
    pillar: Pillar
    severity: Severity
    where: dict[str, tuple[str, ...]]
    """The setting for each type. A `*` stands for every item of a list."""
    is_wrong: Callable[[Any], Answer]
    why: str
    fix: str
    example: str
    docs: str
    default: str = ""
    """What AWS does when the setting is left out, if that is the problem."""
    found: str = ""
    """What the evidence says about a list or a text, which is too long to show."""
    unless: Callable[[Resource], Answer] = lambda resource: False
    """Another setting that makes this one harmless."""


def rule_of(setting: Setting) -> Rule:
    def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
        for resource in architecture.of_type(*setting.where):
            for path in _places(resource, setting.where[resource.type]):
                value = resource.get(*path)
                wrong = all_of([setting.is_wrong(value), negate(setting.unless(resource))])
                if isinstance(wrong, Unknown):
                    yield CouldNotCheck(resource, path, wrong)
                elif wrong:
                    step = Evidence(_said(path, value, setting), resource.line_of(*path))
                    yield Problem(resource, path, (step,))

    return Rule(
        id=setting.id,
        title=setting.title,
        pillar=setting.pillar,
        severity=setting.severity,
        why=setting.why,
        fix=setting.fix,
        example=setting.example,
        docs=setting.docs,
        check=check,
    )


def _places(resource: Resource, path: tuple[str, ...]) -> list[Path]:
    places: list[Path] = [()]
    for step in path:
        if step != "*":
            places = [(*place, step) for place in places]
            continue
        lists = [(place, resource.get(*place)) for place in places]
        # A list that isn't known stays one place, where the value isn't known either.
        places = [
            place
            for p, items in lists
            for place in (
                [(*p, n) for n in range(len(items))]
                if isinstance(items, Seq)
                else [p]
                if isinstance(items, Unknown)
                else []
            )
        ]
    return places


def _said(path: Path, value: Any, setting: Setting) -> str:
    name = next(step for step in reversed(path) if isinstance(step, str))
    if value is ABSENT:
        return f"{name} isn't set, and then {setting.default}"
    return f"{name} {setting.found or f'is {to_text(value)}'}"


# --- when is a value wrong? ---------------------------------------------------------------


def is_on(value: Any) -> Answer:
    return False if value is ABSENT else as_bool(value)


def is_off(value: Any) -> Answer:
    return False if value is ABSENT else negate(as_bool(value))


def is_not_on(value: Any) -> Answer:
    return True if value is ABSENT else negate(as_bool(value))


def is_one_of(*texts: str) -> Callable[[Any], Answer]:
    return lambda value: value if isinstance(value, Unknown) else to_text(value) in texts


def is_unset_or(*texts: str) -> Callable[[Any], Answer]:
    return lambda value: True if value is ABSENT else is_one_of(*texts)(value)


def is_below(least: int) -> Callable[[Any], Answer]:
    def judge(value: Any) -> Answer:
        number = False if value is ABSENT else as_int(value)
        return number if isinstance(number, (bool, Unknown)) else number < least

    return judge


def includes(text: str) -> Callable[[Any], Answer]:
    def judge(value: Any) -> Answer:
        if isinstance(value, Unknown):
            return value
        return any_of(is_one_of(text)(item) for item in value) if isinstance(value, Seq) else False

    return judge


def is_unset_or_includes(text: str) -> Callable[[Any], Answer]:
    return lambda value: True if value is ABSENT else includes(text)(value)


def _without_audit(value: Any) -> Answer:
    if isinstance(value, Unknown):
        return value
    items = value if isinstance(value, Seq) else ()
    kinds = [item.get("Type", ABSENT) if isinstance(item, Map) else item for item in items]
    return negate(any_of(is_one_of("audit")(kind) for kind in kinds))


def _without_task_log(value: Any) -> Answer:
    """The settings of a DMS task are JSON in a text."""
    if value is ABSENT:
        return True
    text = to_text(value)
    if text is None:
        return value if isinstance(value, Unknown) else Unknown("the settings are not one text")
    try:
        logging = json.loads(text).get("Logging") or {}
        return logging.get("EnableLogging") is not True
    except (ValueError, AttributeError):
        return Unknown("the settings are not readable")


def _has_own_stateless_rules(policy: Resource) -> Answer:
    """Then the default is only for what those rules don't match, which may be meant."""
    groups = policy.get("FirewallPolicy", "StatelessRuleGroupReferences")
    return groups if isinstance(groups, Unknown) else bool(groups)


def _is_private_cluster(cluster: Resource) -> Answer:
    public = cluster.get("ResourcesVpcConfig", "EndpointPublicAccess")
    return is_off(public)


def _keeps_history(workflow: Resource) -> Answer:
    kind = workflow.get("StateMachineType")
    return True if kind is ABSENT else negate(is_one_of("EXPRESS")(kind))


# --- the table ----------------------------------------------------------------------------

SETTINGS = [
    Setting(
        id="SEC-018",
        title="Container in privileged mode",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::ECS::TaskDefinition": ("ContainerDefinitions", "*", "Privileged")},
        is_wrong=is_on,
        why="Whoever breaks into this container also controls the server it runs on, and "
        "every other container there. A normal container keeps an attacker inside.",
        fix="Leave Privileged out. If the program needs a special right, add only that one, "
        "with LinuxParameters.Capabilities. A few tools, such as monitoring agents, "
        "really need full access: accept the finding for those. The change starts new "
        "containers.",
        example="""
ContainerDefinitions:
  - Name: app
    Image: public.ecr.aws/nginx/nginx:1.27
    Memory: 256
    Privileged: false
""",
        docs=HUB + "ecs-controls.html#ecs-4",
    ),
    Setting(
        id="SEC-019",
        title="Container with access to all processes on its host",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::ECS::TaskDefinition": ("PidMode",)},
        is_wrong=is_one_of("host"),
        why="The container can see and stop the processes of all other containers on the "
        "server, and read their secrets from memory if it runs as root.",
        fix="Leave PidMode out, or set it to task to share processes only inside one task. "
        "Tools that watch the whole server need host: accept the finding for those.",
        example="""
PidMode: task
""",
        docs=HUB + "ecs-controls.html#ecs-3",
    ),
    Setting(
        id="SEC-020",
        title="Notebook with direct internet access",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::SageMaker::NotebookInstance": ("DirectInternetAccess",)},
        is_wrong=is_unset_or("Enabled"),
        why="Data can leave the notebook without passing through your VPC, so none of your "
        "firewalls, routes or logs see it. Notebooks often hold the most interesting "
        "data, and run packages written by strangers.",
        fix="Set DirectInternetAccess to Disabled and put the notebook in a private subnet. "
        "It then needs a NAT gateway or VPC endpoints to reach SageMaker and S3, which "
        "have an hourly price. The change replaces the notebook, so save its files first.",
        example="""
DirectInternetAccess: Disabled
""",
        docs=HUB + "sagemaker-controls.html#sagemaker-1",
        default="the notebook has direct access",
    ),
    Setting(
        id="SEC-021",
        title="Notebook with root access for all users",
        pillar=Pillar.SECURITY,
        severity=Severity.LOW,
        where={"AWS::SageMaker::NotebookInstance": ("RootAccess",)},
        is_wrong=is_unset_or("Enabled"),
        why="Every user of the notebook can change the system, turn off protection and install "
        "anything. One bad package then has the same power.",
        fix="Set RootAccess to Disabled. Lifecycle scripts still run as root. Users can no "
        "longer install system packages, but Python packages still work. The notebook has "
        "to stop for the change.",
        example="""
RootAccess: Disabled
""",
        docs=HUB + "sagemaker-controls.html#sagemaker-3",
        default="users are root",
    ),
    Setting(
        id="SEC-022",
        title="Transit gateway that accepts attachments automatically",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::EC2::TransitGateway": ("AutoAcceptSharedAttachments",)},
        is_wrong=is_one_of("enable"),
        why="Every account that the gateway is shared with can connect its network without "
        "anybody looking at it. One wrong share is enough to make a foreign network part "
        "of yours.",
        fix="Leave AutoAcceptSharedAttachments out or set it to disable, and accept each "
        "connection by hand. Networks that are already connected stay connected.",
        example="""
AutoAcceptSharedAttachments: disable
""",
        docs=HUB + "ec2-controls.html#ec2-23",
    ),
    Setting(
        id="SEC-023",
        title="Network firewall that passes all traffic",
        pillar=Pillar.SECURITY,
        severity=Severity.HIGH,
        where={
            "AWS::NetworkFirewall::FirewallPolicy": ("FirewallPolicy", "StatelessDefaultActions")
        },
        is_wrong=includes("aws:pass"),
        why="The firewall lets all traffic through before its main rules see it. Those rules "
        "look right and never do anything, so nobody notices.",
        fix="Use aws:forward_to_sfe, which hands the traffic to the main (stateful) rules. "
        "They apply from that moment, so first check that they allow what you need.",
        example="""
FirewallPolicy:
  StatelessDefaultActions: ["aws:forward_to_sfe"]
  StatelessFragmentDefaultActions: ["aws:forward_to_sfe"]
""",
        docs=HUB + "networkfirewall-controls.html#networkfirewall-4",
        found="includes aws:pass",
        unless=_has_own_stateless_rules,
    ),
    Setting(
        id="SEC-024",
        title="Search domain without encryption at rest",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::OpenSearchService::Domain": ("EncryptionAtRestOptions", "Enabled")},
        is_wrong=is_not_on,
        why="The documents, their index and the snapshots are stored as plain data. Many "
        "companies and laws don't allow that for personal data.",
        fix="Turn on EncryptionAtRestOptions. With the standard AWS key, it costs nothing "
        "extra. If the domain is already running, AWS moves the data in the background. "
        "You can't turn the encryption off again.",
        example="""
EncryptionAtRestOptions:
  Enabled: true
""",
        docs=HUB + "opensearch-controls.html#opensearch-1",
        default="nothing is encrypted",
    ),
    Setting(
        id="SEC-025",
        title="Search domain without node-to-node encryption",
        pillar=Pillar.SECURITY,
        severity=Severity.LOW,
        where={"AWS::OpenSearchService::Domain": ("NodeToNodeEncryptionOptions", "Enabled")},
        is_wrong=is_not_on,
        why="The servers of the domain send your documents to each other unencrypted. Without"
        " this setting, you also can't use fine-grained access control, which gives each "
        "user a login.",
        fix="Turn on NodeToNodeEncryptionOptions. You can't turn it off again, and AWS "
        "replaces the servers in the background.",
        example="""
NodeToNodeEncryptionOptions:
  Enabled: true
""",
        docs=HUB + "opensearch-controls.html#opensearch-3",
        default="the traffic is not encrypted",
    ),
    Setting(
        id="SEC-026",
        title="Database proxy that accepts unencrypted connections",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::RDS::DBProxy": ("RequireTLS",)},
        is_wrong=is_not_on,
        why="Clients may connect without encryption, and nobody notices when one does. Then "
        "the queries and the data are readable on the way.",
        fix="Set RequireTLS to true. Clients that don't use TLS are refused from then on, so "
        "check their connection settings first.",
        example="""
RequireTLS: true
""",
        docs=HUB + "rds-controls.html#rds-43",
        default="plain text is accepted",
    ),
    Setting(
        id="SEC-027",
        title="User pool without multi-factor authentication (MFA)",
        pillar=Pillar.SECURITY,
        severity=Severity.LOW,
        where={"AWS::Cognito::UserPool": ("MfaConfiguration",)},
        is_wrong=is_unset_or("OFF"),
        why="One stolen or reused password is enough to take over an account. A second step, "
        "such as a code from an app, stops that.",
        fix="Set MfaConfiguration to OPTIONAL to let users choose, or to ON for everybody. "
        "With ON, every user has to set it up at the next login, and an app that doesn't "
        "know that step stops working. Codes from an app are free, but SMS costs money.",
        example="""
MfaConfiguration: OPTIONAL
EnabledMfas: [SOFTWARE_TOKEN_MFA]
""",
        docs=HUB + "cognito-controls.html#cognito-5",
        default="there is no second step",
    ),
    Setting(
        id="SEC-028",
        title="File transfer without encryption",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::Transfer::Server": ("Protocols",)},
        is_wrong=includes("FTP"),
        why="FTP sends the password and the files as plain text. Anybody on the way can read "
        "both, and log in later.",
        fix="Use SFTP, or FTPS with a certificate. Clients have to change their settings. FTP "
        "can stay next to it for a while, until all of them have moved.",
        example="""
Protocols: [SFTP]
""",
        docs=HUB + "transfer-controls.html#transfer-2",
        found="includes FTP",
    ),
    Setting(
        id="SEC-029",
        title="API protected only by an API key",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::AppSync::GraphQLApi": ("AuthenticationType",)},
        is_wrong=is_one_of("API_KEY"),
        why="The key is inside every app or web page that uses the API, so everybody can read "
        "it and call the API. It also doesn't say who is calling.",
        fix="Set AuthenticationType to AMAZON_COGNITO_USER_POOLS, AWS_IAM or OPENID_CONNECT. "
        "Clients then have to log in, so change them before you switch. If the data is "
        "public anyway, accept this finding.",
        example="""
AuthenticationType: AWS_IAM
""",
        docs=HUB + "appsync-controls.html#appsync-5",
    ),
    Setting(
        id="SEC-030",
        title="Publicly accessible data warehouse",
        pillar=Pillar.SECURITY,
        severity=Severity.HIGH,
        where={"AWS::RedshiftServerless::Workgroup": ("PubliclyAccessible",)},
        is_wrong=is_on,
        why="The warehouse gets an address on the internet. Then only its security group and a "
        "password stand between your data and everybody.",
        fix="Set PubliclyAccessible to false. People and tools outside the VPC then need a "
        "VPN or a server inside it, so plan that first.",
        example="""
PubliclyAccessible: false
""",
        docs=HUB + "redshiftserverless-controls.html#redshiftserverless-3",
    ),
    Setting(
        id="SEC-031",
        title="EKS cluster API open to the internet",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::EKS::Cluster": ("ResourcesVpcConfig", "PublicAccessCidrs")},
        is_wrong=is_unset_or_includes("0.0.0.0/0"),
        why="Everybody can reach the control address of the cluster. They still have to log "
        "in, but a stolen token or a new security hole then works from anywhere.",
        fix="Name the addresses of your office or VPN in PublicAccessCidrs, or turn "
        "EndpointPublicAccess off and EndpointPrivateAccess on. Everyone else, including "
        "your build system, loses access at once.",
        example="""
ResourcesVpcConfig:
  SubnetIds: [subnet-0123456789abcdef0, subnet-0123456789abcdef1]
  PublicAccessCidrs: [203.0.113.0/24]
""",
        docs=HUB + "eks-controls.html#eks-1",
        found="includes 0.0.0.0/0",
        default="every address is allowed",
        unless=_is_private_cluster,
    ),
    Setting(
        id="SEC-032",
        title="Data warehouse without enhanced VPC routing",
        pillar=Pillar.SECURITY,
        severity=Severity.LOW,
        where={"AWS::Redshift::Cluster": ("EnhancedVpcRouting",)},
        is_wrong=is_not_on,
        why="The cluster loads and exports data over a way of its own, not through your VPC. "
        "Your routes, endpoint policies and flow logs don't see what leaves.",
        fix="Set EnhancedVpcRouting to true. The cluster then needs a way to S3 inside the "
        "VPC, such as a gateway endpoint, which is free. Without it, COPY and UNLOAD stop"
        " working. The cluster restarts for the change.",
        example="""
EnhancedVpcRouting: true
""",
        docs=HUB + "redshift-controls.html#redshift-7",
        default="the data takes another way",
    ),
    Setting(
        id="SEC-033",
        title="Automatic updates turned off",
        pillar=Pillar.SECURITY,
        severity=Severity.LOW,
        where={
            "AWS::RDS::DBInstance": ("AutoMinorVersionUpgrade",),
            "AWS::Redshift::Cluster": ("AllowVersionUpgrade",),
            "AWS::DMS::ReplicationInstance": ("AutoMinorVersionUpgrade",),
            "AWS::ElastiCache::ReplicationGroup": ("AutoMinorVersionUpgrade",),
            "AWS::ElastiCache::CacheCluster": ("AutoMinorVersionUpgrade",),
        },
        is_wrong=is_off,
        why="Fixes for known security holes don't arrive by themselves. Somebody has to "
        "remember them, and usually nobody does.",
        fix="Leave the setting out or set it to true. AWS then updates in the maintenance "
        "window, with a short interruption, so choose a quiet time for that window. "
        "Changing the setting itself interrupts nothing.",
        example="""
AutoMinorVersionUpgrade: true
""",
        docs=HUB + "rds-controls.html#rds-13",
    ),
    Setting(
        id="SEC-034",
        title="Disk with encryption turned off",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={
            "AWS::EC2::LaunchTemplate": (
                "LaunchTemplateData",
                "BlockDeviceMappings",
                "*",
                "Ebs",
                "Encrypted",
            ),
            "AWS::EC2::Instance": ("BlockDeviceMappings", "*", "Ebs", "Encrypted"),
        },
        is_wrong=is_off,
        why="Whoever gets a copy of the disk, for example a snapshot that was shared by mistake, "
        "can read everything on it: the application, its logs and temporary files.",
        fix="Set Encrypted to true. It costs nothing extra, and you won't notice a "
        "difference. Only new servers get the encrypted disk. A single server outside a "
        "group is replaced by a new one, so make a snapshot of what is on it first. If "
        "you use a key of your own, what starts the servers needs permission for it.",
        example="""
BlockDeviceMappings:
  - DeviceName: /dev/xvda
    Ebs:
      VolumeSize: 20
      VolumeType: gp3
      Encrypted: true
""",
        docs="https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html",
    ),
    Setting(
        id="SEC-035",
        title="Password policy that allows short passwords",
        pillar=Pillar.SECURITY,
        severity=Severity.MEDIUM,
        where={"AWS::Cognito::UserPool": ("Policies", "PasswordPolicy", "MinimumLength")},
        is_wrong=is_below(8),
        why="A program guesses a short password quickly, and people often use one that they have "
        "somewhere else too.",
        fix="Ask for at least 8 characters, or better 12 or more. Length helps more than "
        "rules about special characters. Users who already have a password keep it until "
        "they change it, so nobody is locked out.",
        example="""
Policies:
  PasswordPolicy:
    MinimumLength: 12
""",
        docs=HUB + "cognito-controls.html#cognito-3",
    ),
    Setting(
        id="OPS-011",
        title="EKS cluster without audit logs",
        pillar=Pillar.OPERATIONAL_EXCELLENCE,
        severity=Severity.MEDIUM,
        where={"AWS::EKS::Cluster": ("Logging", "ClusterLogging", "EnabledTypes")},
        is_wrong=_without_audit,
        why="After a break-in or a mistake, nobody can see who read a secret, deleted "
        "something or gave themselves more rights in the cluster.",
        fix="Add the type audit to EnabledTypes. The log goes to CloudWatch and costs money "
        "for each gigabyte, so give that log group a retention time. Nothing restarts.",
        example="""
Logging:
  ClusterLogging:
    EnabledTypes: [{Type: audit}]
""",
        docs=HUB + "eks-controls.html#eks-8",
        found="doesn't include audit",
        default="nothing is written down",
    ),
    Setting(
        id="OPS-012",
        title="Data migration task without logs",
        pillar=Pillar.OPERATIONAL_EXCELLENCE,
        severity=Severity.MEDIUM,
        where={"AWS::DMS::ReplicationTask": ("ReplicationTaskSettings",)},
        is_wrong=_without_task_log,
        why="When rows are missing or a table fails, nothing says which one or why. You only "
        "see that the numbers don't match.",
        fix="Turn on EnableLogging in the settings of the task. The log goes to CloudWatch, "
        "for a small price for each gigabyte. A running task has to stop for the change.",
        example="""
ReplicationTaskSettings: '{"Logging": {"EnableLogging": true}}'
""",
        docs=HUB + "dms-controls.html#dms-7",
        found="doesn't turn EnableLogging on",
        default="no log is written",
    ),
    Setting(
        id="OPS-013",
        title="Express workflow without logs",
        pillar=Pillar.OPERATIONAL_EXCELLENCE,
        severity=Severity.MEDIUM,
        where={"AWS::StepFunctions::StateMachine": ("LoggingConfiguration", "Level")},
        is_wrong=is_unset_or("OFF"),
        why="An express workflow keeps no history. When one fails, nothing shows which step it "
        "was or why.",
        fix="Turn on logging with the level ERROR, and let the role write to CloudWatch Logs. "
        "You pay for each gigabyte. Standard workflows keep their history for 90 days by "
        "themselves, so this rule is only about express ones.",
        example="""
LoggingConfiguration:
  Level: ERROR
  Destinations:
    - CloudWatchLogsLogGroup:
        LogGroupArn: "arn:aws:logs:eu-west-1:123456789012:log-group:example:*"
""",
        docs=HUB + "stepfunctions-controls.html#stepfunctions-1",
        default="nothing is written down",
        unless=_keeps_history,
    ),
    Setting(
        id="REL-043",
        title="Model endpoint with a single instance",
        pillar=Pillar.RELIABILITY,
        severity=Severity.LOW,
        where={
            "AWS::SageMaker::EndpointConfig": ("ProductionVariants", "*", "InitialInstanceCount")
        },
        is_wrong=is_one_of("1"),
        why="When that server or its Availability Zone fails, the model gives no answers until "
        "a new one has started, which takes minutes.",
        fix="Set InitialInstanceCount to 2 or more, and SageMaker spreads the servers over "
        "Availability Zones. You pay the full price for each one. For tests, one is fine:"
        " accept the finding there.",
        example="""
ProductionVariants:
  - VariantName: main
    ModelName: example
    InitialVariantWeight: 1
    InstanceType: ml.m5.large
    InitialInstanceCount: 2
""",
        docs=HUB + "sagemaker-controls.html#sagemaker-4",
    ),
]
