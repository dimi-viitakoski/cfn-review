"""REL-022: a cache that has only one copy of its data.

Low for a cache in a cluster with several shards, because then only a part is lost.
"""

from collections.abc import Iterator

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
    all_of,
    to_text,
)

GROUP = "AWS::ElastiCache::ReplicationGroup"
REPLICAS, NODES = ("ReplicasPerNodeGroup",), ("NumCacheClusters",)
ELSEWHERE = ("NodeGroupConfiguration", "GlobalReplicationGroupId", "PrimaryClusterId")
"""With one of these, the number of copies is written somewhere else."""


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    for cache in architecture.of_type(GROUP):
        path = NODES if cache.get(*REPLICAS) is ABSENT else REPLICAS
        if any(cache.get(name) is not ABSENT for name in ELSEWHERE):
            continue
        answer = all_of([cache.exists, _is_single(cache, path)])
        if isinstance(answer, Unknown):
            yield CouldNotCheck(cache, path, answer)
        elif answer:
            text = f"{cache.logical_id} has no replica"
            several = to_text(cache.get("NumNodeGroups")) not in (None, "1")
            severity = Severity.LOW if several else None
            yield Problem(cache, path, (Evidence(text, cache.line_of(*path)),), severity)


def _is_single(cache: Resource, path: tuple[str]) -> Answer:
    count = cache.get(*path)
    if isinstance(count, Unknown):
        return count
    return count is ABSENT or to_text(count) == ("1" if path == NODES else "0")


RULE = Rule(
    id="REL-022",
    title="Cache with a single node",
    pillar=Pillar.RELIABILITY,
    severity=Severity.MEDIUM,
    why="When the node fails, everything in the cache is gone, such as the sessions of all users. "
    "Until a new node is filled again, every request goes to the database, which may be too much "
    "for it.",
    fix="Add a replica in another Availability Zone and turn on automatic failover and Multi-AZ. "
    "The second node costs as much as the first. If losing the cache does no harm, accept this "
    "finding with that reason.",
    example="""
NumCacheClusters: 2
AutomaticFailoverEnabled: true
MultiAZEnabled: true
""",
    docs="https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/AutoFailover.html",
    check=check,
)
