"""Which rules look at which types of resources.

A type counts for a rule when the rule's own source names it, or when the rule reports it in one of
its bad templates. A shared module that only a few rules use, such as the table of jobs, belongs to
those rules. What only the widely shared modules name, such as a route table, is listed without
rules: the tool needs it to understand the rest.
"""

import ast
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).parent.parent
PACKAGE = ROOT / "cfn_review"
TYPE = re.compile(r"AWS::\w+::\w+")
FEW = 3
NOT_READ = {"AWS::CloudFormation::Stack"}
"""Named in the source, but nobody looks inside."""


def known_types() -> dict[str, str]:
    from cfn_review.settings import SETTINGS

    rules = {
        path.stem.upper().replace("_", "-"): path
        for path in sorted((PACKAGE / "rules").glob("*_*.py"))
        if not path.stem.startswith("_")
    }
    modules = {rule: _modules_of(path) for rule, path in rules.items()}
    found: dict[str, set[str]] = defaultdict(set)
    for rule, path in rules.items():
        names = _types_in(path) | _reported(rule)
        for module in modules[rule]:
            if sum(module in used for used in modules.values()) <= FEW:
                names |= _types_in(PACKAGE / f"{module}.py")
        for name in names:
            found[name].add(rule)
    for setting in SETTINGS:
        for name in setting.where:
            found[name].add(setting.id)
    for path in PACKAGE.glob("*.py"):
        if path.name in ("coverage.py", "join.py"):  # these only name types, no rule uses them
            continue
        for name in _types_in(path) - NOT_READ:
            found.setdefault(name, set())
    return {name: " ".join(sorted(ids)) for name, ids in sorted(found.items())}


def _reported(rule_id: str) -> set[str]:
    from cfn_review.engine import find_rules, review
    from cfn_review.resolve import resolve
    from cfn_review.scenarios import build_scenario
    from cfn_review.template import load

    [rule] = [rule for rule in find_rules() if rule.id == rule_id]
    types = set()
    for path in (ROOT / "tests" / "rules" / rule_id).glob("bad*.yaml"):
        template = load(path)
        architecture = resolve(template, build_scenario(template))
        for finding in review("t", architecture, [rule]).findings:
            if finding.resource in architecture.resources:
                types.add(architecture.resources[finding.resource].type)
    return {name for name in types if TYPE.fullmatch(name)}


def _types_in(path: Path) -> set[str]:
    texts = (n.value for n in ast.walk(_tree(path)) if isinstance(n, ast.Constant))
    return {text for text in texts if isinstance(text, str) and TYPE.fullmatch(text)}


def _modules_of(path: Path) -> set[str]:
    """The shared modules it uses, also through others."""
    seen: set[str] = set()
    todo = _imports(path)
    while todo:
        name = todo.pop()
        if name not in seen and (PACKAGE / f"{name}.py").exists():
            seen.add(name)
            todo |= _imports(PACKAGE / f"{name}.py")
    return seen


def _imports(path: Path) -> set[str]:
    modules = (n.module or "" for n in ast.walk(_tree(path)) if isinstance(n, ast.ImportFrom))
    return {name.split(".")[1] for name in modules if name.startswith("cfn_review.")}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))
