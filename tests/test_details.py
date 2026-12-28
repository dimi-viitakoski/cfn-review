"""Small decisions in rules that the templates in tests/rules/ don't show.

Each was found by `tools/mutate.py`: somebody could have broken it, and no test would have noticed.
"""

import pytest

from cfn_review.engine import find_rules, review
from cfn_review.given import given_to, need_of
from cfn_review.model import Architecture, Unknown
from cfn_review.network import build_network
from cfn_review.permissions import Need, lets_in, may, strays
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse
from cfn_review.uses import is_named
from cfn_review.workers import find_workers, has_public_address

RULES = {rule.id: rule for rule in find_rules()}

NETWORK = """
Parameters: {Any: {Type: String}, More: {Type: 'List<AWS::EC2::Subnet::Id>'}}
Resources:
  Vpc: {Type: AWS::EC2::VPC, Properties: {CidrBlock: 10.0.0.0/16}}
  Gateway: {Type: AWS::EC2::InternetGateway}
  Subnet: {Type: AWS::EC2::Subnet, Properties: {VpcId: !Ref Vpc, CidrBlock: 10.0.1.0/24}}
  Table: {Type: AWS::EC2::RouteTable, Properties: {VpcId: !Ref Vpc}}
  Link:
    Type: AWS::EC2::SubnetRouteTableAssociation
    Properties: {SubnetId: !Ref Subnet, RouteTableId: !Ref Table}
"""
DATABASE = """
  Db: {Type: AWS::RDS::DBInstance, Properties: {VPCSecurityGroups: [!Ref DbGroup]}}
  DbGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      VpcId: !Ref Vpc
      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 3306, ToPort: 3306, CidrIp: SOURCE}]
"""
BALANCED = """
  Balancer:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties: {Type: KIND, Subnets: SUBNETS, SecurityGroups: [!Ref Outer]}
  Listener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      LoadBalancerArn: !Ref Balancer
      Port: 80
      Protocol: PROTOCOL
      DefaultActions: [{Type: forward, TargetGroupArn: !Ref Targets}]
  Targets:
    Type: AWS::ElasticLoadBalancingV2::TargetGroup
    Properties: {Port: 8080, Protocol: HTTP, VpcId: !Ref Vpc, Targets: [{Id: !Ref Server}]}
  Outer:
    Type: AWS::EC2::SecurityGroup
    Properties:
      VpcId: !Ref Vpc
      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}]
  Server:
    Type: AWS::EC2::Instance
    Properties: {SubnetId: !Ref Subnet, SecurityGroupIds: [!Ref Inner]}
  Inner:
    Type: AWS::EC2::SecurityGroup
    Properties:
      VpcId: !Ref Vpc
      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 8080, ToPort: 8080, CidrIp: 0.0.0.0/0}]
"""
LOOP = """
Resources:
  Topic: {Type: AWS::SNS::Topic}
  Queue: {Type: AWS::SQS::Queue}
  Again:
    Type: AWS::SNS::Subscription
    Properties: {TopicArn: !Ref Topic, Protocol: lambda, Endpoint: !GetAtt Code.Arn FILTER}
  Code:
    Type: AWS::Lambda::Function
    Properties:
      Role: !GetAtt Role.Arn
      Environment: {Variables: {TOPIC: !Ref Topic}}
      Code:
        ZipFile: |
          def handler(event, context):
              sns.publish(TopicArn=os.environ["TOPIC"], Message="x")
  Role:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyDocument:
            Statement: {Effect: Allow, Action: ALLOWED, Resource: '*'}
"""


def build(text: str, **parts: str) -> str:
    for name, value in parts.items():
        text = text.replace(name, value)
    return text


def balanced(kind: str = "application", protocol: str = "HTTP", subnets: str = "!Ref More") -> str:
    return NETWORK + build(BALANCED, KIND=kind, PROTOCOL=protocol, SUBNETS=subnets)


def nat(route: str) -> str:
    return (
        NETWORK
        + f"  Way: {{Type: AWS::EC2::Route, Properties: {{RouteTableId: !Ref Table, {route}}}}}\n"
        + "  Back: {Type: AWS::EC2::Route, Properties: {RouteTableId: !Ref Table, "
        "DestinationCidrBlock: 0.0.0.0/0, NatGatewayId: !Ref Nat}}\n"
        "  Nat: {Type: AWS::EC2::NatGateway, Properties: {SubnetId: !Ref Subnet}}\n"
    )


def servers(count: int) -> str:
    return "Resources:\n" + "".join(f"  S{n}: {{Type: AWS::EC2::Instance}}\n" for n in range(count))


WHO = (
    "{AssumeRolePolicyDocument: {Statement: {Effect: Allow, Principal: {Service: NAME}, "
    "Action: 'sts:AssumeRole'}}}"
)
TRUST = """
Resources:
  Login: {Type: AWS::IAM::OIDCProvider, Properties: {Url: ISSUER}}
  Role:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement:
          - Effect: Allow
            Principal: {Federated: !Ref Login}
            Action: sts:AssumeRoleWithWebIdentity
"""


def origin(domain: str) -> str:
    return (
        "Resources:\n  Files: {Type: AWS::S3::Bucket}\n"
        "  Site: {Type: AWS::CloudFront::Distribution, Properties: {DistributionConfig: {Origins: "
        f"[{{Id: a, DomainName: {domain}, CustomOriginConfig: "
        "{OriginProtocolPolicy: http-only}}]}}}\n"
    )


def script(hidden: str) -> str:
    return (
        f"Parameters: {{Pin: {{Type: String, NoEcho: {hidden}}}}}\nResources: {{S: {{Type: "
        "'AWS::EC2::Instance', Properties: {UserData: {'Fn::Base64': !Sub 'start ${Pin}'}}}}"
    )


def method(function: str) -> str:
    return (
        "Resources:\n"
        f"  F: {{Type: AWS::Lambda::Function, Properties: {{Runtime: python3.13, {function}}}}}\n"
        "  M: {Type: AWS::ApiGateway::Method, Properties: {HttpMethod: GET, Integration: "
        "{Type: AWS_PROXY, Uri: !Sub 'arn:aws:apigateway:eu-west-1:lambda:path/2015-03-31/"
        "functions/${F.Arn}/invocations'}}}\n"
    )


def helper(user: str, properties: str) -> str:
    return (
        "Resources:\n  F: {Type: AWS::Lambda::Function, Properties: {Runtime: python3.13}}\n"
        "  Logs: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: !Sub '/aws/lambda/${F}'}}\n"
        f"  User: {{Type: '{user}', Properties: {{{properties}}}}}\n"
    )


def _role(action: str, service: str) -> str:
    return (
        "  Role: {Type: AWS::IAM::Role, Properties: {AssumeRolePolicyDocument: {Statement: {Effect:"
        f" Allow, Principal: {{Service: {service}.amazonaws.com}}, Action: 'sts:AssumeRole'}}}}, "
        "Policies: [{PolicyName: a, PolicyDocument: {Statement: {Effect: Allow, "
        f"Action: '{action}', Resource: '*'}}}}}}]}}}}\n"
    )


def project(kind: str, action: str) -> str:
    return (
        "Resources:\n  Build: {Type: AWS::CodeBuild::Project, Properties: {ServiceRole: !GetAtt "
        "Role.Arn, Environment: {EnvironmentVariables: [{Name: A, Value: name, "
        f"Type: {kind}}}]}}}}}}\n" + _role(action, "codebuild")
    )


def step(provider: str, action: str) -> str:
    return (
        "Resources:\n  Line: {Type: AWS::CodePipeline::Pipeline, Properties: {RoleArn: !GetAtt "
        "Role.Arn, Stages: [{Name: a, Actions: [{Name: b, ActionTypeId: {Category: Deploy, "
        f"Owner: AWS, Provider: {provider}, Version: '1'}}, Configuration: {{ServiceName: s}}}}]}}]"
        "}}\n" + _role(action, "codepipeline")
    )


CASES = {
    # A subnet with one other way out is not only a circle to the NAT gateway itself.
    "nat-with-another-way": (
        "COST-005", nat("DestinationCidrBlock: 10.9.0.0/16, VpcPeeringConnectionId: pcx-1"), [],
    ),
    "network-load-balancer": ("SEC-036", balanced("network", "TCP"), []),
    "application-load-balancer": ("SEC-036", balanced(), ["low"]),
    "everyone-covers-unknown-subnets": ("REL-007", balanced(), []),
    "udp-has-no-security-group-check": ("REL-045", balanced("network", "UDP"), []),
    "whole-vpc-by-text": ("SEC-015", NETWORK + build(DATABASE, SOURCE="10.0.0.0/16"), ["low"]),
    "part-of-the-vpc": ("SEC-015", NETWORK + build(DATABASE, SOURCE="10.0.1.0/24"), []),
    "a-database-without-monitoring": (
        "LAB-005", "Resources: {D: {Type: 'AWS::RDS::DBInstance'}}", [],
    ),
    "five-servers-fit": ("LAB-004", servers(5), []),
    "loop": ("REL-026", build(LOOP, FILTER="", ALLOWED="sns:Publish"), ["high"]),
    "loop-with-a-filter": (
        "REL-026", build(LOOP, FILTER=", FilterPolicy: {a: [b]}", ALLOWED="sns:Publish"), [],
    ),
    "loop-that-may-not-write": ("REL-026", build(LOOP, FILTER="", ALLOWED="s3:GetObject"), []),
    "a-key-with-one-good-statement": (
        "REL-027",
        "Resources: {K: {Type: 'AWS::KMS::Key', Properties: {KeyPolicy: {Statement: ["
        "{Effect: Allow, Principal: {AWS: 'arn:aws:iam::123456789012:root'}, Action: 'kms:*'},"
        "{Effect: Allow, Principal: {AWS: 'arn:aws:iam::123456789012:role/a'},"
        " Action: 'kms:Decrypt'}]}}}}",
        [],
    ),
    "only-one-rule-deletes-old-versions": (
        "COST-003",
        "Resources: {B: {Type: 'AWS::S3::Bucket', Properties: {VersioningConfiguration: "
        "{Status: Enabled}, LifecycleConfiguration: {Rules: ["
        "{Status: Enabled, NoncurrentVersionExpiration: {NoncurrentDays: 9}},"
        "{Status: Enabled, ExpirationInDays: 90}]}}}}",
        [],
    ),
    "a-website-that-aws-keeps-closed": (
        "SEC-007",
        "Resources: {B: {Type: 'AWS::S3::Bucket', Properties: {WebsiteConfiguration: "
        "{IndexDocument: a.html}}}, P: {Type: 'AWS::S3::BucketPolicy', Properties: {Bucket: "
        "!Ref B, PolicyDocument: {Statement: {Effect: Allow, Principal: '*', Action: "
        "'s3:GetObject', Resource: !Sub '${B.Arn}/*'}}}}}",
        ["high"],
    ),
    "one-account-may-call": (
        "SEC-007",
        "Resources: {P: {Type: 'AWS::Lambda::Permission', Properties: "
        "{Principal: '123456789012', Action: 'lambda:InvokeFunction', FunctionName: x}}}",
        [],
    ),
    "everyone-may-call": (
        "SEC-007",
        "Resources: {P: {Type: 'AWS::Lambda::Permission', Properties: "
        "{Principal: '*', Action: 'lambda:InvokeFunction', FunctionName: x}}}",
        ["high"],
    ),
    "somebody-may-call": (
        "SEC-007",
        "Parameters: {Who: {Type: String}}\nResources: {P: {Type: 'AWS::Lambda::Permission', "
        "Properties: {Principal: !Ref Who, Action: 'lambda:InvokeFunction', FunctionName: x}}}",
        ["unknown"],
    ),
    "a-tag-that-is-not-for-kubernetes": (
        "PERF-002",
        "Parameters: {T: {Type: String}}\nResources: {G: {Type: "
        "'AWS::AutoScaling::AutoScalingGroup', Properties: {MinSize: 1, MaxSize: 4, "
        "Tags: [{Key: !Sub 'team-${T}', Value: x}]}}}",
        ["medium"],
    ),
    "network-load-balancer-needs-no-group": ("REL-007", balanced("network", "TCP"), []),
    "one-container-was-the-plan": (
        "REL-030",
        "Resources:\n  S: {Type: AWS::ECS::Service, Properties: {DesiredCount: 1}}\n"
        "  T: {Type: AWS::ApplicationAutoScaling::ScalableTarget, Properties: {MinCapacity: 1, "
        "ScalableDimension: 'ecs:service:DesiredCount', ResourceId: !Ref S}}",
        [],
    ),
    "a-processor-that-is-not-known": (
        "SUS-001",
        "Parameters: {A: {Type: CommaDelimitedList}}\nResources: {F: {Type: "
        "'AWS::Lambda::Function', Properties: {Runtime: python3.13, Architectures: !Ref A}}}",
        ["unknown"],
    ),
    "a-login-provider-that-is-not-github": (
        "SEC-012", TRUST.replace("ISSUER", "https://login.example.com"), [],
    ),
    "github-as-a-resource": (
        "SEC-012", TRUST.replace("ISSUER", "https://token.actions.githubusercontent.com"),
        ["critical"],
    ),
    "a-website-in-a-bucket-has-no-https": ("SEC-037", origin("!GetAtt Files.DomainName"), []),
    "a-website-address-as-text": (
        "SEC-037", origin("x.s3-website-eu-west-1.amazonaws.com"), [],
    ),
    "another-server-without-https": ("SEC-037", origin("api.example.com"), ["medium"]),
    "a-hidden-value-in-a-start-script": ("SEC-010", script("true"), ["medium"]),
    "a-value-that-is-not-hidden": ("SEC-010", script("false"), []),
    "a-function-that-may-run-just-long-enough": ("REL-029", method("Timeout: 29"), []),
    "a-function-with-the-default-time": ("REL-029", method("MemorySize: 128"), []),
    "a-function-that-runs-too-long": ("REL-029", method("Timeout: 60"), ["medium"]),
    "zones-that-are-not-known": (
        "REL-001",
        "Parameters: {Z: {Type: String}}\nResources: {G: {Type: "
        "'AWS::AutoScaling::AutoScalingGroup', Properties: {MinSize: 2, MaxSize: 4, "
        "AvailabilityZones: [!Ref Z]}}}",
        ["unknown"],
    ),
    "a-listener-without-an-action": (
        "SEC-005", NETWORK + build(BALANCED, KIND="application", PROTOCOL="HTTP",
        SUBNETS="!Ref More").replace("DefaultActions", "Actions"), [],
    ),
    "a-function-only-for-cloudformation": (
        "OPS-001", helper("Custom::Thing", "ServiceToken: !GetAtt F.Arn"), [],
    ),
    "a-function-that-a-macro-uses": (
        "OPS-001", helper("AWS::CloudFormation::Macro", "FunctionName: !GetAtt F.Arn"), [],
    ),
    "a-function-that-a-timer-uses-too": (
        "OPS-001", helper("AWS::Events::Rule", "Targets: [{Id: a, Arn: !GetAtt F.Arn}]"),
        ["medium"],
    ),
    "a-build-that-reads-a-secret": ("REL-014", project("SECRETS_MANAGER", "s3:Get*"), ["high"]),
    "a-build-that-may-read-it": (
        "REL-014", project("SECRETS_MANAGER", "secretsmanager:GetSecretValue"), [],
    ),
    "a-build-that-reads-a-parameter": ("REL-014", project("PARAMETER_STORE", "s3:Get*"), ["high"]),
    "a-build-that-may-read-the-parameter": (
        "REL-014", project("PARAMETER_STORE", "ssm:GetParameters"), [],
    ),
    "a-step-for-containers": ("REL-014", step("ECS", "s3:*"), ["high"]),
    "a-step-that-may-change-containers": ("REL-014", step("ECS", "ecs:UpdateService"), []),
    "a-step-for-codedeploy": ("REL-014", step("CodeDeploy", "s3:*"), ["high"]),
    "a-step-that-may-start-codedeploy": (
        "REL-014", step("CodeDeploy", "codedeploy:CreateDeployment"), [],
    ),
    "network-load-balancer-behind-a-closed-door": (
        "REL-007", balanced("network", "TCP").replace(
            "FromPort: 8080, ToPort: 8080, CidrIp: 0.0.0.0/0",
            "FromPort: 8080, ToPort: 8080, CidrIp: 10.9.0.0/16",
        ), [],
    ),
    "thirty-seconds-is-close-enough": ("REL-029", method("Timeout: 30"), []),
    "a-log-group-chosen-by-its-name": (
        "COST-002",
        "Resources:\n  F: {Type: AWS::Lambda::Function, Properties: "
        "{LoggingConfig: {LogGroup: my-logs}}}\n"
        "  L: {Type: AWS::Logs::LogGroup, Properties: "
        "{LogGroupName: my-logs, RetentionInDays: 30}}\n",
        [],
    ),
    "one-of-the-groups-may-be-its-own": (
        "COST-002",
        "Parameters: {N: {Type: String}}\nResources:\n"
        "  F: {Type: AWS::Lambda::Function, Properties: {FunctionName: !Ref N}}\n"
        "  A: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: /aws/lambda/a}}\n"
        "  B: {Type: AWS::Logs::LogGroup, Properties: {LogGroupName: other}}\n",
        ["unknown"],
    ),
    "a-schedule-may-call-any-function": (
        "REL-005",
        "Parameters: {Which: {Type: String}}\nResources:\n"
        "  F: {Type: AWS::Lambda::Function}\n"
        "  R: {Type: AWS::Events::Rule, Properties: {ScheduleExpression: rate(1 day), "
        "Targets: [{Id: a, Arn: !Ref Which}]}}\n",
        ["unknown"],
    ),
    "a-helper-that-others-get-too": (
        "OPS-001", helper("Custom::Thing", "ServiceToken: !GetAtt F.Arn")
        + "Outputs: {Arn: {Value: !GetAtt F.Arn}}\n",
        ["medium"],
    ),
}  # fmt: skip


@pytest.mark.parametrize(("name", "text", "expected"), CASES.values(), ids=CASES)
def test_a_small_decision(name: str, text: str, expected: list[str]) -> None:
    template = parse(text)
    found = review("t", resolve(template, build_scenario(template)), [RULES[name]])
    levels = [f.severity.value for f in found.findings] + ["unknown" for _ in found.unchecked]
    assert levels == expected


# --- the parts that rules share -----------------------------------------------------------


def architecture(text: str) -> Architecture:
    template = parse(text)
    return resolve(template, build_scenario(template))


@pytest.mark.parametrize(
    ("server", "more", "expected"),
    [
        ("SubnetId: !Ref Subnet", "", False),
        ("SubnetId: !Ref Any", "", "unknown"),
        (
            "SubnetId: !Ref Subnet",
            "  Ip: {Type: AWS::EC2::EIP, Properties: {InstanceId: !Ref S}}\n",
            True,
        ),
        ("ImageId: x", "", False),
        ("NetworkInterfaces: [{SubnetId: !Ref Subnet, AssociatePublicIpAddress: true}]", "", True),
    ],
)
def test_which_servers_have_a_public_address(server: str, more: str, expected: object) -> None:
    built = architecture(
        NETWORK + f"  S: {{Type: AWS::EC2::Instance, Properties: {{{server}}}}}\n" + more
    )
    answer = has_public_address(built, build_network(built), find_workers(built)["S"])
    assert ("unknown" if isinstance(answer, Unknown) else answer) == expected


@pytest.mark.parametrize(
    ("resource", "value", "found"),
    [
        ("{Type: AWS::RDS::DBInstance}", "!GetAtt T.Endpoint.Address", False),
        ("{Type: AWS::RDS::DBInstance}", "!GetAtt T.MasterUserSecret.SecretArn", True),
        ("{Type: AWS::S3::Bucket}", "!Ref T", True),
        ("{Type: AWS::S3::Bucket}", "!GetAtt T.WebsiteURL", False),
        ("{Type: AWS::DynamoDB::Table}", "!GetAtt T.StreamArn", False),
    ],
)
def test_what_a_variable_names(resource: str, value: str, found: bool) -> None:
    built = architecture(
        f"Resources:\n  T: {resource}\n  U: {{Type: X, Properties: {{V: {value}}}}}\n"
    )
    assert (given_to(built, built.resources["U"].get("V")) is not None) == found


def test_only_some_rights_are_about_the_files_in_a_bucket() -> None:
    built = architecture("Resources: {B: {Type: 'AWS::S3::Bucket'}, Q: {Type: 'AWS::SQS::Queue'}}")
    bucket, queue = built.resources["B"], built.resources["Q"]
    assert need_of("s3:GetObject", bucket).objects
    assert not need_of("s3:ListBucket", bucket).objects
    assert not need_of("sqs:SendMessage", queue).objects


@pytest.mark.parametrize(
    ("trust", "expected"),
    [
        ("{}", True),  # made by SAM
        (WHO.replace("NAME", "!Sub 'states.${AWS::URLSuffix}'"), True),
        (WHO.replace("NAME", "!Sub 'events.${AWS::URLSuffix}'"), False),
        (WHO.replace("NAME", "[events.amazonaws.com, states.amazonaws.com]"), True),
        (WHO.replace("NAME", "events.amazonaws.com"), False),
    ],
)
def test_which_services_may_use_a_role(trust: str, expected: bool) -> None:
    built = architecture(f"Resources: {{R: {{Type: 'AWS::IAM::Role', Properties: {trust}}}}}")
    assert lets_in(built.resources["R"], "states.amazonaws.com") is expected


@pytest.mark.parametrize(
    ("about", "expected"), [("!GetAtt T.StreamArn", True), ("!GetAtt T.Arn", False)]
)
def test_a_right_for_the_stream_of_a_table(about: str, expected: bool) -> None:
    built = architecture(
        "Resources:\n  T: {Type: AWS::DynamoDB::Table}\n  R: {Type: AWS::IAM::Role, Properties: "
        "{Policies: [{PolicyName: a, PolicyDocument: {Statement: {Effect: Allow, Action: "
        f"'dynamodb:GetRecords', Resource: {about}}}}}}}]}}}}\n"
    )
    need = Need("dynamodb:GetRecords", built.resources["T"], inside="/stream/x")
    assert may(built, built.resources["R"], need) is expected


@pytest.mark.parametrize(
    ("text", "expected"), [("files-of-shop", True), ("other", False), ("", False)]
)
def test_a_name_that_somebody_else_writes(text: str, expected: bool) -> None:
    built = architecture(
        "Resources:\n  B: {Type: AWS::S3::Bucket, Properties: {BucketName: files-of-shop}}\n"
        f"  U: {{Type: X, Properties: {{A: 'arn:aws:s3:::{text}'}}}}\n"
    )
    assert is_named(built, built.resources["B"], "BucketName") is expected


def test_a_launch_template_says_whether_servers_get_an_address() -> None:
    built = architecture(
        NETWORK + "  L: {Type: AWS::EC2::LaunchTemplate, Properties: {LaunchTemplateData: "
        "{NetworkInterfaces: [{AssociatePublicIpAddress: true, Groups: [!Ref Vpc]}]}}}\n"
        "  G: {Type: AWS::AutoScaling::AutoScalingGroup, Properties: "
        "{VPCZoneIdentifier: [!Ref Subnet], LaunchTemplate: {LaunchTemplateId: !Ref L}}}\n"
    )
    worker = find_workers(built)["G"]
    assert has_public_address(built, build_network(built), worker) is True
    assert isinstance(worker.groups[0], Unknown)  # a VPC is no security group


def test_a_key_may_name_the_role_in_one_statement_of_several() -> None:
    built = architecture(
        "Resources:\n  R: {Type: AWS::IAM::Role}\n  K: {Type: AWS::KMS::Key, Properties: "
        "{KeyPolicy: {Statement: [{Effect: Allow, Action: 'kms:*', Principal: {AWS: "
        "'arn:aws:iam::123456789012:root'}}, {Effect: Allow, Action: 'kms:Decrypt', "
        "Principal: {AWS: !GetAtt R.Arn}}]}}}\n"
    )
    role, key = built.resources["R"], built.resources["K"]
    assert may(built, role, Need("kms:Decrypt", key)) is True
    assert may(built, role, Need("kms:Encrypt", key)) is False


@pytest.mark.parametrize(("bucket", "count"), [("!Ref B", 1), ("!Ref Other", 0)])
def test_a_policy_for_a_bucket_from_elsewhere_strays_nowhere(bucket: str, count: int) -> None:
    built = architecture(
        "Parameters: {Other: {Type: String}}\nResources:\n  B: {Type: AWS::S3::Bucket, "
        "Properties: {BucketName: example}}\n"
        f"  P: {{Type: AWS::S3::BucketPolicy, Properties: {{Bucket: {bucket}, PolicyDocument: "
        "{Statement: {Effect: Allow, Principal: '*', Action: 's3:GetObject', "
        "Resource: 'arn:aws:s3:::something-else/*'}}}}\n"
    )
    assert len(list(strays(built))) == count
