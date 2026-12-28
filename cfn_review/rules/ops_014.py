"""OPS-014: a container whose output is written nowhere.

On servers of your own, the output stays on the server until the container is removed.
"""

from collections.abc import Iterator

from cfn_review.model import (
    ABSENT,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Rule,
    Seq,
    Severity,
    Unknown,
    to_text,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for task in architecture.of_type("AWS::ECS::TaskDefinition"):
        containers = task.get("ContainerDefinitions")
        silent, logging = [], 0
        for number, container in enumerate(containers if isinstance(containers, Seq) else ()):
            if not isinstance(container, Map) or "FirelensConfiguration" in container:
                continue  # that one collects the logs of the others
            path = ("ContainerDefinitions", number, "LogConfiguration")
            value = task.get(*path)
            if value is ABSENT:
                silent.append(
                    (path, to_text(task.get(*path[:2], "Name")) or f"number {number + 1}")
                )
            elif isinstance(value, Unknown):
                yield CouldNotCheck(task, path, value)
                logging += 1
            else:
                logging += 1
        if not silent:
            continue
        if isinstance(task.exists, Unknown):
            yield CouldNotCheck(task, silent[0][0], task.exists)
            continue
        steps = [
            Evidence(f"container {n} has no LogConfiguration", task.line_of(*p)) for p, n in silent
        ]
        needs = task.get("RequiresCompatibilities")
        fargate = isinstance(needs, Seq) and any(to_text(item) == "FARGATE" for item in needs)
        lost = fargate and not logging
        if lost:
            text = "on Fargate there is no server where the output stays"
            steps.append(Evidence(text, task.line_of("RequiresCompatibilities")))
        yield Problem(task, silent[0][0], tuple(steps), Severity.MEDIUM if lost else None)


RULE = Rule(
    id="OPS-014",
    title="Container without a log configuration",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.LOW,
    why="When the container crashes, nobody can see why: what it wrote is gone together with it.",
    fix="Send the output to CloudWatch Logs with the awslogs driver, and give the log group a "
    "retention time. The role in ExecutionRoleArn needs logs:CreateLogStream and "
    "logs:PutLogEvents. You pay for each gigabyte. The change starts new tasks.",
    example="""
LogConfiguration:
  LogDriver: awslogs
  Options:
    awslogs-group: !Ref AppLogs
    awslogs-region: !Ref AWS::Region
    awslogs-stream-prefix: app
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/ecs-controls.html#ecs-9",
    check=check,
)
