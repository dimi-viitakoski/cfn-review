"""One review out of several of the same template, each with other parameter values.

The same problem in several scenarios is one finding, as severe as in the worst of them.
"""

from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from typing import Any

from cfn_review.model import Finding, LeftOut, NotLookedAt, Review, Unchecked


def merge(reviews: Sequence[Review]) -> Review:
    """Expects at least one. A single one stays as it is."""
    if len(reviews) == 1:
        return reviews[0]
    missed = _group(reviews, lambda r: r.unchecked, lambda u: (u.rule.id, u.resource, u.path))
    return replace(
        reviews[0],
        findings=sorted(
            map(_finding, _group(reviews, lambda r: r.findings, lambda f: f.identity)),
            key=Finding.sort_key,
        ),
        unchecked=sorted(map(_unchecked, missed), key=Unchecked.sort_key),
        left_out=sorted(
            map(_left_out, _group(reviews, lambda r: r.left_out, lambda r: r.logical_id)),
            key=lambda r: r.line,
        ),
        not_looked_at=_not_looked_at(reviews),
        notes=list(dict.fromkeys(note for review in reviews for note in review.notes)),
        stacks=list(dict.fromkeys(stack for review in reviews for stack in review.stacks)),
        crashes=list({crash.rule.id: crash for r in reviews for crash in r.crashes}.values()),
        scenarios=[review.scenario for review in reviews],
    )


def _group[T](
    reviews: Iterable[Review], items: Callable[[Review], Iterable[T]], key: Callable[[T], Any]
) -> list[dict[str, T]]:
    """The same thing in every scenario that has it, by the name of the scenario."""
    found: dict[Any, dict[str, T]] = defaultdict(dict)
    for review in reviews:
        for item in items(review):
            found[key(item)][review.scenario.name] = item
    return list(found.values())


def _finding(versions: dict[str, Finding]) -> Finding:
    worst_in = min(versions, key=lambda name: versions[name].severity.rank)
    worst = versions[worst_in]
    differ = any(version.severity is not worst.severity for version in versions.values())
    return replace(worst, scenarios=tuple(versions), worst_in=worst_in if differ else "")


def _unchecked(versions: dict[str, Unchecked]) -> Unchecked:
    return replace(next(iter(versions.values())), scenarios=tuple(versions))


def _left_out(versions: dict[str, LeftOut]) -> LeftOut:
    return replace(next(iter(versions.values())), scenarios=tuple(versions))


def _not_looked_at(reviews: Iterable[Review]) -> list[NotLookedAt]:
    found: dict[str, dict[str, int]] = defaultdict(dict)
    for review in reviews:
        for item in review.not_looked_at:
            found[item.type] |= item.lines
    return [NotLookedAt(kind, lines) for kind, lines in sorted(found.items())]
