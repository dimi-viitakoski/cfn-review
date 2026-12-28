"""REL-006: a fixed name on a resource that an ordinary change replaces.

Only types where another setting forces a replacement, according to the CloudFormation schemas.
For most others, such as buckets and log groups, only the name itself does, so a name is harmless.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
)

NAMED = {
    "AWS::EC2::SecurityGroup": (("GroupName",), "description"),
    "AWS::ElasticLoadBalancingV2::TargetGroup": (("Name",), "port or protocol"),
    "AWS::ElasticLoadBalancingV2::LoadBalancer": (("Name",), "scheme"),
    "AWS::RDS::DBInstance": (("DBInstanceIdentifier",), "storage encryption"),
    "AWS::RDS::DBCluster": (("DBClusterIdentifier",), "encryption key"),
    "AWS::ElastiCache::ReplicationGroup": (("ReplicationGroupId",), "encryption at rest"),
    "AWS::ElastiCache::CacheCluster": (("ClusterName",), "port or engine"),
    "AWS::Budgets::Budget": (("Budget", "BudgetName"), "notifications or who gets them"),
}
"""The path of the name, and an example of a change that replaces the resource."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for resource in architecture.of_type(*NAMED):
        path, change = NAMED[resource.type]
        name = resource.get(*path)
        if name is ABSENT:
            continue
        # A partly known text, such as `${AWS::StackName}-db`, is a fixed name too.
        if isinstance(name, Unknown) and not name.pieces:
            yield CouldNotCheck(resource, path, name)
            continue
        line = resource.line_of(*path)
        steps = (
            Evidence(f"{resource.logical_id} has a fixed name", line),
            Evidence(f"changing its {change} replaces it", resource.line),
        )
        yield Problem(resource, path, steps)


RULE = Rule(
    id="REL-006",
    title="Fixed name on a resource that may be replaced",
    pillar=Pillar.RELIABILITY,
    severity=Severity.LOW,
    why="CloudFormation creates the new resource before it deletes the old one, and two can't have "
    "the same name. So one day an ordinary change fails, and the stack rolls back.",
    fix="In a new stack, leave the name out: CloudFormation makes a unique one, and a Name tag "
    "keeps it readable. In a running stack, don't just remove it, because that replaces the "
    "resource too, and a new database starts empty. Give it a new name on the day it must be "
    "replaced.",
    example="""
AppSecurityGroup:
  Type: AWS::EC2::SecurityGroup
  Properties:
    GroupDescription: Lets the load balancer in
    Tags:
      - {Key: Name, Value: example-app}
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/"
    "aws-properties-name.html",
    check=check,
)
