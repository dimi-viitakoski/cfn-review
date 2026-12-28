"""Review whole projects: find which templates use each other, and review those together.

    docker compose run --rm -T --entrypoint python test tools/systems.py FOLDER > systems.jsonl

For development only. FOLDER holds one folder for each project. A user writes down which stacks
belong together; here it's guessed: nested stacks by their file, imports by the name of the export.
Prints one line for each system, with what the review says together and for each template alone.
"""

import json
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

SUFFIXES = (".yaml", ".yml", ".json", ".template")
NESTED = {
    "AWS::CloudFormation::Stack": "TemplateURL",
    "AWS::Serverless::Application": "Location",
}
HOLE = re.compile(r"\$\{([^}!]+)\}")
SAME = "example"
"""For parameters without a default that are part of the name of an export, such as a project."""


def main(folder: str) -> None:
    projects = sorted(p for p in Path(folder).iterdir() if p.is_dir())
    with ProcessPoolExecutor(max_workers=4) as pool:
        for lines in pool.map(look, projects, chunksize=2):
            for line in lines:
                print(json.dumps(line))


def look(project: Path) -> list[dict[str, Any]]:
    from cfn_review.sam import expand
    from cfn_review.template import TemplateError, load

    templates: dict[str, Any] = {}
    refused: dict[str, str] = {}
    for path in sorted(p for p in project.rglob("*") if p.is_file() and p.suffix in SUFFIXES):
        name = path.relative_to(project).as_posix()
        try:
            template = load(path)
            expand(template)
            templates[name] = template
        except TemplateError as error:
            refused[name] = str(error)
    uses = {name: _children(name, templates) for name in templates}
    exports = {name: _exports(template) for name, template in templates.items()}
    imports = {name: _imports(template) for name, template in templates.items()}
    links: dict[str, set[str]] = defaultdict(set)
    values: dict[str, dict[str, str]] = defaultdict(dict)
    for name, wanted in imports.items():
        for text in wanted:
            for owner in _owners(name, text, exports):
                links[name].add(owner[0])
                values[name].update(owner[1])
                values[owner[0]].update(owner[2])
                break
    for name, given in values.items():
        for parameter, value in given.items():
            known = templates[name].parameters.get(parameter)
            if known and known.allowed_values and value not in known.allowed_values:
                given[parameter] = known.allowed_values[0]
    done: set[frozenset[str]] = set()
    alone: dict[str, Any] = {}
    lines = []
    children = {child for found in uses.values() for child in found}
    for start in templates:
        if start in children or not (uses[start] or links[start]):
            continue
        group, todo = set[str](), [start]
        while todo:
            name = todo.pop()
            if name not in group:
                group.add(name)
                todo += [*uses[name], *links[name]]
                todo += [parent for parent, found in uses.items() if name in found]
        if len(group) > 1 and frozenset(group) not in done:
            done.add(frozenset(group))
            lines.append(
                _review(project.name, start, sorted(group), templates, values, children, alone)
            )
    if refused:
        lines.append({"project": project.name, "refused": refused})
    return lines


def _review(
    project: str,
    start: str,
    group: list[str],
    templates: dict[str, Any],
    values: dict[str, dict[str, str]],
    children: set[str],
    done_alone: dict[str, Any],
) -> dict[str, Any]:
    from cfn_review.engine import review, rules_for
    from cfn_review.join import GivenStack, join
    from cfn_review.resolve import resolve
    from cfn_review.sam import expand
    from cfn_review.scenarios import ScenarioError, build_scenario
    from cfn_review.template import TemplateError

    rules = rules_for("production")
    line: dict[str, Any] = {"project": project, "start": start, "stacks": group}
    line["nested"] = sum(name in children for name in group)
    given = [
        GivenStack(
            _label(name),
            templates[name],
            name,
            None if name in children else _label(name),
            {} if name in children else values[name],
        )
        for name in group
    ]
    begin = time.monotonic()
    try:
        architecture = join(given)
        if filled := _fill(given, architecture.notes):
            given = filled
            architecture = join(given)
        together = review("t", architecture, rules)
    except (TemplateError, ScenarioError) as error:
        return line | {"refused": str(error)}
    except Exception as error:  # a crash is part of what this looks for
        return line | {"crash": f"{type(error).__name__}: {error}"[:300]}
    line["seconds"] = round(time.monotonic() - begin, 2)
    files = {stack.name: stack.file for stack in architecture.stacks}

    def place(resource: str) -> str:
        label, _, name = resource.rpartition("/")
        return f"{files.get(label, label)}/{name}"

    now = {(f.rule.id, place(f.resource), f.path): f for f in together.findings}
    open_now = {(u.rule.id, place(u.resource), u.path): u.reason for u in together.unchecked}
    alone: dict[tuple[str, str, str], str] = {}
    open_alone = set()
    for name in group:
        if name not in done_alone:
            template = expand(templates[name])
            done_alone[name] = review("t", resolve(template, build_scenario(template)), rules)
        result = done_alone[name]
        for f in result.findings:
            alone[f.rule.id, f"{name}/{f.resource}", f.path] = f.severity.value
        open_alone |= {(u.rule.id, f"{name}/{u.resource}", u.path) for u in result.unchecked}
    line["resources"] = len(architecture.resources)
    line["notes"] = list(together.notes)
    line["new"] = [
        [*key, f.severity.value, [step.text for step in f.evidence]]
        for key, f in now.items()
        if alone.get(key) != f.severity.value
    ]
    line["all"] = [
        [*key, f.severity.value, [step.text for step in f.evidence]] for key, f in now.items()
    ]
    line["gone"] = [[*key, was] for key, was in alone.items() if key not in now]
    line["kept"] = len(now) - len(line["new"])
    line["open"] = [len(open_alone), len(open_now)]
    line["reasons"] = sorted(set(open_now.values()))
    return line


def _fill(given: list[Any], notes: list[str]) -> list[Any]:
    """A user gives the parameters that are part of a name. Here they all get the same value."""
    found = [re.search(r"parameter '([^'/]+)/([^'/]+)' has no default", note) for note in notes]
    wanted = {(match[1], match[2]) for match in found if match}
    if not wanted:
        return []
    return [
        replace(g, values=g.values | {name: SAME for label, name in wanted if label == g.label})
        for g in given
    ]


def _label(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")


# --- nested stacks ------------------------------------------------------------------------


def _children(name: str, templates: dict[str, Any]) -> set[str]:
    found = set()
    for resource in templates[name].resources.values():
        if (key := NESTED.get(resource.type)) is None:
            continue
        value = resource.properties.get(key)
        texts = [text for text in _texts(value) if re.search(r"\.(ya?ml|json|template)", text)]
        if not texts:
            continue
        steps = [part for part in texts[-1].split("?")[0].split("/") if part not in ("", ".", "..")]
        scores = {
            other: (_same_end(steps, other.split("/")), _same_start(name, other))
            for other in templates
            if other != name
        }
        best = max(scores.values(), default=(0, 0))
        if best[0]:
            found.add(next(other for other, score in scores.items() if score == best))
    return found


def _texts(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [text for item in value.values() for text in _texts(item)]
    if isinstance(value, list):
        return [text for item in value for text in _texts(item)]
    return [value] if isinstance(value, str) else []


def _same_end(one: list[str], other: list[str]) -> int:
    count = 0
    for a, b in zip(reversed(one), reversed(other), strict=False):
        if a != b:
            break
        count += 1
    return count


def _same_start(one: str, other: str) -> int:
    count = 0
    for a, b in zip(one.split("/")[:-1], other.split("/")[:-1], strict=False):
        if a != b:
            break
        count += 1
    return count


# --- exports and imports ------------------------------------------------------------------


def _name(value: Any) -> str | None:
    """`${Network}-Vpc` for a Sub, a Join or a text."""
    if isinstance(value, str):
        return value
    if not isinstance(value, dict) or len(value) != 1:
        return None
    [(key, item)] = value.items()
    if key == "Ref":
        return "${" + str(item) + "}"
    if key == "Fn::Sub":
        return item if isinstance(item, str) else None
    if key == "Fn::Join" and isinstance(item, list) and len(item) == 2:
        parts = [_name(part) for part in item[1]] if isinstance(item[1], list) else [None]
        return None if None in parts else str(item[0]).join(str(part) for part in parts)
    return None


def _exports(template: Any) -> list[str]:
    bodies = [body.get("Export") for body in template.outputs.values() if isinstance(body, dict)]
    names = [_name(body.get("Name")) for body in bodies if isinstance(body, dict)]
    return [name for name in names if name]


def _imports(template: Any) -> list[str]:
    found: dict[str, None] = {}

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if "Fn::ImportValue" in value and (name := _name(value["Fn::ImportValue"])):
                found[name] = None
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for resource in template.resources.values():
        walk(resource.properties)
    walk(template.outputs)
    return list(found)


def _owners(
    user: str, wanted: str, exports: dict[str, list[str]]
) -> list[tuple[str, dict[str, str], dict[str, str]]]:
    """Who exports it, nearest folder first, with the values that make both names the same."""
    found = []
    plain = HOLE.sub("\0", wanted)
    for owner, names in exports.items():
        for name in names:
            if owner == user or HOLE.sub("\0", name) != plain:
                continue
            mine: dict[str, str] = {}
            theirs: dict[str, str] = {}
            for here, there in zip(HOLE.findall(wanted), HOLE.findall(name), strict=True):
                if there == "AWS::StackName" and not here.startswith("AWS::"):
                    mine[here] = _label(owner)
                elif not here.startswith("AWS::") and not there.startswith("AWS::"):
                    mine[here] = theirs[there] = SAME
            found.append((-_same_start(user, owner), owner, mine, theirs))
    return [(owner, mine, theirs) for _, owner, mine, theirs in sorted(found, key=lambda f: f[:2])]


if __name__ == "__main__":
    main(sys.argv[1]) if sys.argv[1:] else sys.exit(__doc__)
