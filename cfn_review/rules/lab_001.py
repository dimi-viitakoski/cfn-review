"""LAB-001: IAM users, groups or roles, which a Learner Lab doesn't let you create."""

from collections.abc import Iterator

from cfn_review import lab
from cfn_review.model import Architecture, Evidence, Pillar, Problem, Rule, Severity

REFUSED = {
    "AWS::IAM::User": "a user",
    "AWS::IAM::Group": "a group",
    "AWS::IAM::Role": "a role",
}


def check(architecture: Architecture) -> Iterator[Problem]:
    for resource in architecture.of_type(*REFUSED):
        text = f"{resource.logical_id} is {REFUSED[resource.type]}, refused by {lab.GUIDE}"
        yield Problem(resource, (), (Evidence(text, resource.line),))


RULE = Rule(
    id="LAB-001",
    title="IAM resource that a Learner Lab can't create",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.HIGH,
    why="The deployment stops here and rolls back. A Learner Lab lets you use the role it comes "
    "with, but not create your own users, groups or roles.",
    fix="Use the ready-made role LabRole, or for servers the instance profile LabInstanceProfile. "
    "LabRole may do far more than your code needs, so outside the lab go back to a role of your "
    "own. " + lab.OTHER_LAB,
    example="""
Role: !Sub "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/LabRole"
""",
    docs="https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html",
    check=check,
    only_for=lab.PROFILE,
)
