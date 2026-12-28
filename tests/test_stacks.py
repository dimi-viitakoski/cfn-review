"""Two realistic stacks without findings, and what is found after breaking one thing at a time."""

from pathlib import Path

import pytest

from cfn_review.engine import review, rules_for
from cfn_review.resolve import resolve
from cfn_review.scenarios import build_scenario
from cfn_review.template import parse

STACKS = Path(__file__).parent / "stacks"
Edit = tuple[str, str]
"""A text that occurs once in the stack, and what replaces it. A text ending in `...` means the
whole resource with that name."""

FROM_BALANCER = (
    "- {IpProtocol: tcp, FromPort: 8080, ToPort: 8080, SourceSecurityGroupId: !Ref BalancerGroup}"
)
FROM_APP = "- {IpProtocol: tcp, FromPort: 5432, ToPort: 5432, SourceSecurityGroupId: !Ref AppGroup}"
ALL_PORTS = '- {IpProtocol: "-1", CidrIp: 0.0.0.0/0}'
DATABASE_PORT = "- {IpProtocol: tcp, FromPort: 5432, ToPort: 5432, CidrIp: 0.0.0.0/0}"
ROUTE = "{RouteTableId: !Ref DataTable, DestinationCidrBlock: 0.0.0.0/0, GatewayId: !Ref Gateway}"
DATA_IS_PUBLIC = (
    "  JoinPublicA:",
    f"  DataOut: {{Type: AWS::EC2::Route, DependsOn: Attachment, Properties: {ROUTE}}}\n"
    "  JoinPublicA:",
)
ADDRESS = "  AddressA: {Type: AWS::EC2::EIP,"
ZONE_OF_APP_B = "10.20.11.0/24, AvailabilityZone: !Select [1"
ZONE_OF_DATA_B = "10.20.21.0/24, AvailabilityZone: !Select [1"
REDIRECT = '{Type: redirect, RedirectConfig: {Protocol: HTTPS, Port: "443", StatusCode: HTTP_301}}'
SOURCE = '            Condition: {ArnEquals: {"aws:SourceArn": !Ref Source}}\n'

START_SCRIPT = (
    "        InstanceType: t3.small\n",
    "        InstanceType: t3.small\n        UserData: {Fn::Base64: apt-get install -y nginx}\n",
)
ALL_POWER = """\
  P: {Type: AWS::IAM::InstanceProfile, Properties: {Roles: [!Ref Admin]}}
  Admin:
    Type: AWS::IAM::Role
    Properties: {ManagedPolicyArns: ["arn:aws:iam::aws:policy/AdministratorAccess"]}
"""

WEB: dict[str, tuple[list[Edit], list[str]]] = {
    "clean": ([], []),
    "servers open on all ports": ([(FROM_BALANCER, ALL_PORTS)], ["SEC-002 critical AppGroup"]),
    "private database open on all ports": (
        [(FROM_APP, ALL_PORTS)],
        ["SEC-002 critical DataGroup"],
    ),
    "public database open on all ports": (
        [
            (FROM_APP, ALL_PORTS),
            ("PubliclyAccessible: false", "PubliclyAccessible: true"),
            DATA_IS_PUBLIC,
        ],
        ["SEC-001 critical DataGroup", "SEC-002 critical DataGroup", "SEC-006 high DataSubnets"],
    ),
    "all ports and the database port on two lines": (
        [(FROM_APP, f"{ALL_PORTS}\n        {DATABASE_PORT}")],
        ["SEC-001 high DataGroup", "SEC-002 critical DataGroup"],
    ),
    "database port open over IPv6": (
        [(FROM_APP, '- {IpProtocol: tcp, FromPort: 5000, ToPort: 6000, CidrIpv6: "::/0"}')],
        ["SEC-001 high DataGroup"],
    ),
    "database in a public subnet": ([DATA_IS_PUBLIC], ["SEC-006 high DataSubnets"]),
    "NAT gateway that doesn't wait": (
        [(f"{ADDRESS} DependsOn: Attachment,", ADDRESS)],
        ["REL-011 medium NatA"],
    ),
    "one NAT gateway": (
        [("NatGatewayId: !Ref NatB", "NatGatewayId: !Ref NatA")],
        ["COST-005 medium NatB", "REL-002 medium NatA"],
    ),
    "one NAT gateway, second zone exported": (
        [
            ("NatGatewayId: !Ref NatB", "NatGatewayId: !Ref NatA"),
            ("[!Ref AppA, !Ref AppB]", "[!Ref AppA]"),
            ("Resources:\n", "Outputs:\n  Spare: {Value: !Ref AppB}\nResources:\n"),
        ],
        ["COST-005 medium NatB", "REL-001 medium Servers", "REL-002 medium NatA"],
    ),
    "one NAT gateway, second zone empty": (
        [
            ("NatGatewayId: !Ref NatB", "NatGatewayId: !Ref NatA"),
            ("[!Ref AppA, !Ref AppB]", "[!Ref AppA]"),
        ],
        ["COST-005 medium NatB", "REL-001 medium Servers"],
    ),
    "one NAT gateway, places not known": (
        [
            ("NatGatewayId: !Ref NatB", "NatGatewayId: !Ref NatA"),
            ("[!Ref AppA, !Ref AppB]", "[!Ref AppA]"),
            ("Parameters:\n", "Parameters:\n  Place: {Type: AWS::EC2::Subnet::Id}\n"),
            (
                "  Alerts:",
                "  Tool: {Type: AWS::EC2::Instance, Properties: {SubnetId: !Ref Place}}\n  Alerts:",
            ),
        ],
        ["COST-005 medium NatB", "REL-001 medium Servers", "REL-002 medium NatA"],
    ),
    "load balancer open on all ports": (
        [("- {IpProtocol: tcp, FromPort: 80, ToPort: 80, CidrIp: 0.0.0.0/0}", ALL_PORTS)],
        ["SEC-002 medium BalancerGroup"],
    ),
    "servers closed for the load balancer": (
        [(FROM_BALANCER, FROM_BALANCER.replace("8080", "80"))],
        ["REL-007 high Targets"],
    ),
    "load balancer in private subnets": (
        [("Subnets: [!Ref PublicA, !Ref PublicB]", "Subnets: [!Ref AppA, !Ref AppB]")],
        ["REL-008 high Balancer"],
    ),
    "servers that may do everything": (
        [
            (START_SCRIPT[0], START_SCRIPT[0] + "        IamInstanceProfile: {Name: !Ref P}\n"),
            ("  Servers:\n", ALL_POWER + "  Servers:\n"),
        ],
        ["SEC-008 high Admin"],
    ),
    "servers that download, with a way out": ([START_SCRIPT], []),
    "servers that download, wrong route table": (
        [START_SCRIPT, ("RouteTableId: !Ref AppTableB}", "RouteTableId: !Ref DataTable}")],
        ["REL-009 high Server"],
    ),
    "servers in one zone": (
        [(ZONE_OF_APP_B, ZONE_OF_APP_B[:-1] + "0")],
        ["REL-001 medium Servers"],
    ),
    "database in one zone": (
        [(ZONE_OF_DATA_B, ZONE_OF_DATA_B[:-1] + "0")],
        ["REL-001 high DataSubnets"],
    ),
    "a zone that is not known": (
        [
            ("Parameters:\n", "Parameters:\n  Zone: {Type: AWS::EC2::AvailabilityZone::Name}\n"),
            (ZONE_OF_APP_B + ', !GetAZs ""]', "10.20.11.0/24, AvailabilityZone: !Ref Zone"),
        ],
        ["REL-001 unknown Servers"],
    ),
    "no S3 endpoint": ([("FilesEndpoint...", "")], ["COST-001 low NatA"]),
    "no scaling, no health check": (
        [("Growth...", ""), ("      HealthCheckType: ELB\n", "")],
        ["PERF-002 medium Servers", "REL-003 medium Servers"],
    ),
    "waste": (
        [
            ("DiskAlmostFull...", ""),
            ("VolumeType: gp3", "VolumeType: gp2"),
            ("  AddressB:", "  Spare: {Type: AWS::EC2::EIP}\n  AddressB:"),
            ("NoncurrentVersionExpiration: {NoncurrentDays: 30}", "ExpirationInDays: 90"),
            ("Description: Database\n", "Description: Database\n      GroupName: shop-data\n"),
        ],
        [
            "COST-003 low Files",
            "COST-004 low Spare",
            "OPS-001 medium Servers",
            "PERF-001 low Server",
            "REL-006 low DataGroup",
        ],
    ),
    "no update policy": (
        [("    UpdatePolicy: {AutoScalingRollingUpdate: {MinInstancesInService: 1}}\n", "")],
        ["OPS-002 medium Servers"],
    ),
    "plain HTTP": (
        [(REDIRECT, "{Type: forward, TargetGroupArn: !Ref Targets}")],
        ["SEC-005 high Plain"],
    ),
}

EVENTS: dict[str, tuple[list[Edit], list[str]]] = {
    "clean": ([], []),
    "careless, but only a schedule calls it": (
        [
            ("      DeadLetterConfig: {TargetArn: !GetAtt Failed.Arn}\n", ""),
            ("EventPattern: {source: [example.shop]}", "ScheduleExpression: rate(1 day)"),
        ],
        ["REL-005 low Worker"],
    ),
    "not allowed to call": ([("AllowUpload...", "")], ["REL-012 high OnUpload"]),
    "no alarm": ([("WorkerFails...", "")], ["OPS-001 medium Worker"]),
    "no alarm for a helper of CloudFormation": (
        [
            ("AllowUpload...", ""),
            ("WorkerFails...", ""),
            (
                "OnUpload...",
                "  Setup: {Type: Custom::Setup, Properties: {ServiceToken: !GetAtt Worker.Arn}}\n",
            ),
        ],
        [],
    ),
    "no alarm for a helper that is also called by an event": (
        [
            ("WorkerFails...", ""),
            (
                "  OnUpload:",
                "  Setup: {Type: Custom::Setup, Properties: {ServiceToken: !GetAtt Worker.Arn}}\n"
                "  OnUpload:",
            ),
        ],
        ["OPS-001 medium Worker"],
    ),
    "careless": (
        [
            ("WorkerLogs...", ""),
            ("      DeadLetterConfig: {TargetArn: !GetAtt Failed.Arn}\n", ""),
            ("      Architectures: [arm64]\n", ""),
            (SOURCE, ""),
        ],
        [
            "COST-002 low Worker",
            "REL-005 medium Worker",
            "SEC-004 medium OrdersPolicy",
            "SUS-001 info Worker",
        ],
    ),
    "open": (
        [
            ("Principal: {Service: sns.amazonaws.com}", 'Principal: "*"'),
            (SOURCE, ""),
            ("TABLE_NAME: example", "DB_PASSWORD: example-only-1"),
        ],
        ["SEC-003 critical Worker", "SEC-007 high OrdersPolicy"],
    ),
}


def edited(stack: str, edits: list[Edit]) -> str:
    text = (STACKS / f"{stack}.yaml").read_text()
    for old, new in edits:
        if old.endswith("..."):
            old = _resource(text, old.removesuffix("..."))
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def found_after(stack: str, edits: list[Edit]) -> list[str]:
    template = parse(edited(stack, edits))
    result = review(stack, resolve(template, build_scenario(template)), rules_for("production"))
    found = [f"{f.rule.id} {f.severity.value} {f.resource}" for f in result.findings]
    return sorted(found + [f"{u.rule.id} unknown {u.resource}" for u in result.unchecked])


def _resource(text: str, name: str) -> str:
    lines = text.splitlines(keepends=True)
    start = lines.index(f"  {name}:\n")
    end = start + 1
    while end < len(lines) and lines[end].startswith("   "):
        end += 1
    return "".join(lines[start:end])


@pytest.mark.parametrize("change", WEB)
def test_the_web_stack(change: str) -> None:
    edits, expected = WEB[change]
    assert found_after("web", edits) == expected


@pytest.mark.parametrize("change", EVENTS)
def test_the_events_stack(change: str) -> None:
    edits, expected = EVENTS[change]
    assert found_after("events", edits) == expected
