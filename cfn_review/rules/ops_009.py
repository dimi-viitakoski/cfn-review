"""OPS-009: Config rules about resources that Config doesn't record.

Only for rules that name their types, and for a few well-known rules by AWS.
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
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    as_bool,
    to_text,
)

GROUP = ("RecordingGroup",)
ABOUT = {
    "S3_BUCKET_": "AWS::S3::Bucket",
    "INCOMING_SSH_DISABLED": "AWS::EC2::SecurityGroup",
    "RDS_STORAGE_ENCRYPTED": "AWS::RDS::DBInstance",
    "ENCRYPTED_VOLUMES": "AWS::EC2::Volume",
    "LAMBDA_FUNCTION_PUBLIC_ACCESS_PROHIBITED": "AWS::Lambda::Function",
}
"""The start of a rule's name, and what it looks at."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    recorders = architecture.of_type("AWS::Config::ConfigurationRecorder")
    if len(recorders) != 1 or architecture.generated:
        return
    recorder = recorders[0]
    group, listed = recorder.get(*GROUP), recorder.get(*GROUP, "ResourceTypes")
    if not isinstance(group, Map) or "RecordingStrategy" in group or not isinstance(listed, Seq):
        return
    if any(isinstance(item, Unknown) for item in listed):
        return
    everything = as_bool(group.get("AllSupported", "false"))
    recorded = {to_text(item) for item in listed}
    steps = [
        Evidence(f"{rule.logical_id} is about {kind}", rule.line)
        for rule in architecture.of_type("AWS::Config::ConfigRule")
        if rule.exists is True
        for kind in _types(rule)
        if kind not in recorded
    ]
    answer = all_of([recorder.exists, everything is False])
    if steps and isinstance(answer, Unknown):
        yield CouldNotCheck(recorder, GROUP, answer)
    elif steps and answer:
        first = Evidence("it records only the types listed here", recorder.line_of(*GROUP))
        yield Problem(recorder, GROUP, (first, *steps[:5]))


def _types(rule: Resource) -> Iterator[str]:
    scope = rule.get("Scope", "ComplianceResourceTypes")
    if isinstance(scope, Seq):
        yield from (text for text in map(to_text, scope) if text)
    elif scope is ABSENT:
        name = to_text(rule.get("Source", "SourceIdentifier")) or ""
        yield from (kind for start, kind in ABOUT.items() if name.startswith(start))


RULE = Rule(
    id="OPS-009",
    title="Config rule for types that aren't recorded",
    pillar=Pillar.OPERATIONAL_EXCELLENCE,
    severity=Severity.MEDIUM,
    why="A rule can only judge what Config records. These rules find nothing, and that looks "
    "the same as if everything were in order.",
    fix="Add the missing types to the recorder, or let it record all types. Config costs money "
    "for each change that it records, so in a busy account list just the types that your rules "
    "need.",
    example="""
RecordingGroup:
  AllSupported: false
  ResourceTypes:
    - AWS::S3::Bucket
    - AWS::EC2::SecurityGroup
""",
    docs="https://docs.aws.amazon.com/config/latest/developerguide/select-resources.html",
    check=check,
)
