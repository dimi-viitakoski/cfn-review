"""What the tool covers, for people and for programs. Needs no template."""

import json
from collections.abc import Mapping, Sequence
from typing import Any

from cfn_review import __version__
from cfn_review.coverage import FOR_EVERY_TYPE, SERVICES, known_types, other_types, types_of
from cfn_review.model import Rule

SCHEMA = 1
LIMIT = (
    "A type that isn't listed here has no rules: check it yourself, or write a rule for it. "
    'A review names such types under "Types without rules".'
)
NUMBERS = (
    "The number after a type says how many rules look at it, at least. With a 1 or 2, the tool "
    "finds only one or two kinds of mistakes there. A type without a number, such as a route "
    "table, only helps the tool to understand the others."
)


def markdown(rules: Sequence[Rule]) -> str:
    looked_at = sum(bool(ids) for ids in known_types().values())
    blocks = [
        "# What cfn-review covers",
        f"{len(rules)} rules look at {looked_at} types of resources. {LIMIT}",
        f"{NUMBERS} To see which rules they are, use `--coverage --format json`.",
        "## Services the rules are made for",
        "| Service | Types with rules |\n|---|---|\n"
        + "\n".join(f"| {name} | {_shown(types_of(name))} |" for name in SERVICES),
        "## Other services, covered only in part",
        _shown(other_types()),
        "## For every type",
        "\n".join(f"- `{rule.id}` {rule.title}" for rule in rules if rule.id in FOR_EVERY_TYPE),
    ]
    return "\n\n".join(blocks) + "\n"


def as_json(rules: Sequence[Rule]) -> str:
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "tool": {"name": "cfn-review", "version": __version__},
        "how_to_read": f"{LIMIT} {NUMBERS}",
        "services": {name: types_of(name) for name in SERVICES},
        "other_types": other_types(),
        "every_type": list(FOR_EVERY_TYPE),
        "rules": {rule.id: rule.title for rule in rules},
    }
    return json.dumps(document, indent=2) + "\n"


def _shown(types: Mapping[str, tuple[str, ...]]) -> str:
    return ", ".join(
        f"`{kind.split('::', 1)[1]}`" + (f" ({len(ids)})" if ids else "")
        for kind, ids in types.items()
    )
