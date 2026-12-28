"""REL-025: a Glue job that never starts by itself.

Medium when a trigger is there but was never switched on, because that is clearly a mistake. Low
when nothing starts the job: somebody may do that by hand.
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
    all_of,
    as_bool,
    negate,
    to_text,
)
from cfn_review.uses import is_named, is_passed_on, users_of

START = ("StartOnCreation",)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for trigger in architecture.of_type("AWS::Glue::Trigger"):
        if to_text(trigger.get("Type")) not in ("SCHEDULED", "CONDITIONAL"):
            continue
        value = trigger.get(*START)
        started = False if value is ABSENT else as_bool(value)
        answer = all_of([trigger.exists, negate(started)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(trigger, START, answer)
        elif answer:
            text = f"{trigger.logical_id} is made, but not switched on"
            steps = (Evidence(text, trigger.line_of(*START)),)
            yield Problem(trigger, START, steps, Severity.MEDIUM)
    if architecture.generated:
        return
    for job in architecture.of_type("AWS::Glue::Job"):
        name = job.logical_id
        if (
            job.exists is True
            and not is_passed_on(architecture, name)
            and not users_of(architecture, name)
            and not is_named(architecture, job, "Name")
        ):
            yield Problem(job, (), (Evidence(f"nothing in the template starts {name}", job.line),))


RULE = Rule(
    id="REL-025",
    title="Glue job that never starts",
    pillar=Pillar.RELIABILITY,
    severity=Severity.LOW,
    why="The stack looks complete, but no data is ever processed. A schedule in CloudFormation "
    "stays off until StartOnCreation is true, and nothing reports that.",
    fix="Add a trigger for the job and set StartOnCreation to true. Every run costs money for the "
    "time it takes, so check the schedule first. If you start the job by hand or from another "
    "stack, accept this finding with that reason.",
    example="""
Type: SCHEDULED
Schedule: cron(0 3 * * ? *)
StartOnCreation: true
Actions:
  - JobName: !Ref NightlyLoad
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-glue-trigger.html",
    check=check,
)
