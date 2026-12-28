"""LAB-005: a feature that a Learner Lab refuses: enhanced monitoring of a database, Spot servers,
EC2 Fleet, and a CloudTrail trail that writes to CloudWatch Logs.
"""

from collections.abc import Iterator

from cfn_review import lab
from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Pillar,
    Problem,
    Resource,
    Rule,
    Severity,
    Unknown,
    as_int,
    to_text,
)

FLEETS = ("AWS::EC2::EC2Fleet", "AWS::EC2::SpotFleet")
SHARE = "OnDemandPercentageAboveBaseCapacity"


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for resource, path, refused, feature in _features(architecture):
        if isinstance(refused, Unknown):
            yield CouldNotCheck(resource, path, refused)
        elif refused:
            text = f"it uses {feature}, refused by {lab.GUIDE}"
            yield Problem(resource, path, (Evidence(text, resource.line_of(*path)),))


def _features(architecture: Architecture) -> Iterator[tuple[Resource, lab.Path, Answer, str]]:
    for fleet in architecture.of_type(*FLEETS):
        yield fleet, (), True, "an EC2 fleet"
    for database in architecture.of_type("AWS::RDS::DBInstance"):
        interval = ("MonitoringInterval",)
        yield database, interval, _above_zero(database, interval), "enhanced monitoring"
    for trail in architecture.of_type("AWS::CloudTrail::Trail"):
        logs = ("CloudWatchLogsLogGroupArn",)
        yield trail, logs, _is_set(trail, logs), "CloudWatch Logs for a trail"
    for resource, start in lab.launch_settings(architecture):
        market = (*start, "InstanceMarketOptions", "MarketType")
        yield resource, market, _is_spot(resource, market), "Spot servers"
        price = (*start, "SpotPrice")
        yield resource, price, _is_set(resource, price), "Spot servers"
    for group in architecture.of_type("AWS::AutoScaling::AutoScalingGroup"):
        share = ("MixedInstancesPolicy", "InstancesDistribution", SHARE)
        yield group, share, _below_hundred(group, share), "Spot servers"


def _is_set(resource: Resource, path: lab.Path) -> Answer:
    value = resource.get(*path)
    return value if isinstance(value, Unknown) else value is not ABSENT


def _above_zero(resource: Resource, path: lab.Path) -> Answer:
    seconds = 0 if resource.get(*path) is ABSENT else as_int(resource.get(*path))
    return seconds if isinstance(seconds, Unknown) else seconds > 0


def _below_hundred(resource: Resource, path: lab.Path) -> Answer:
    percent = 100 if resource.get(*path) is ABSENT else as_int(resource.get(*path))
    return percent if isinstance(percent, Unknown) else percent < 100


def _is_spot(resource: Resource, path: lab.Path) -> Answer:
    market = resource.get(*path)
    return market if isinstance(market, Unknown) else to_text(market) == "spot"


RULE = Rule(
    id="LAB-005",
    title="Feature that a Learner Lab refuses",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.HIGH,
    why="The lab doesn't support this feature, so the deployment probably fails and rolls back, "
    "although the template is fine in an ordinary account.",
    fix="Turn the feature off for the lab, for example with a condition on a parameter, so the "
    "same template keeps it elsewhere. Servers must be On-Demand, and an interval of 0 turns "
    "enhanced monitoring off. " + lab.OTHER_LAB,
    example="""
MonitoringInterval: 0
""",
    docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Monitoring.OS.html",
    check=check,
    only_for=lab.PROFILE,
)
