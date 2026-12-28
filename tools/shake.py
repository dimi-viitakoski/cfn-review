"""Try to break the rules: change every value in the templates, one at a time.

    docker compose run --rm -T --entrypoint python test tools/shake.py tests/rules > shake.jsonl

For development only. What it expects:
- Whatever stands in one place, no rule crashes: `maybe` (an If whose condition is not known),
  `unknown`, `text`, `list`, `map`, `empty` and `gone`.
- `surer`: a value that is not known never leads to a certain finding that wasn't there. Read what
  it prints: sometimes that is right, as nobody can pass in the id of a resource that this same
  stack still has to create.
- `order`: the resources in another order give the same findings.
Prints one line for each difference: file, way, place, what happened.
"""

import json
import random
import sys
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

SUFFIXES = (".yaml", ".yml", ".json", ".template")
UNSET, NOTHING = "NoDefaultHere", "AWS::NoValue"
MOST = 600
"""Changes for one file. From a larger one it takes a random part, the same each time."""


def main(folders: list[str]) -> None:
    files = sorted(p for folder in folders for p in Path(folder).rglob("*") if p.is_file())
    paths = [p for p in files if p.suffix in SUFFIXES]
    total: Counter[str] = Counter()
    with ProcessPoolExecutor(max_workers=4) as pool:
        for path, counts, lines in pool.map(look, paths, chunksize=2):
            total.update(counts)
            for line in lines:
                print(json.dumps([path, *line]))
    print(dict(total), file=sys.stderr)


def look(
    path: Path, only: list[Any] | None = None, ways: tuple[str, ...] = ()
) -> tuple[str, dict[str, int], list[Any]]:
    from cfn_review.engine import review, rules_for
    from cfn_review.model import Map, Seq
    from cfn_review.resolve import resolve
    from cfn_review.sam import expand
    from cfn_review.scenarios import build_scenario
    from cfn_review.template import Parameter, TemplateError, load

    rules = only or rules_for("learner-lab")
    counts: Counter[str] = Counter()
    lines: list[Any] = []

    def found(template: Any) -> list[Any]:
        template = expand(template)
        done = review("t", resolve(template, build_scenario(template)), rules)
        return sorted(
            [[f.rule.id, f.resource, f.path, f.severity.value] for f in done.findings]
            + [[u.rule.id, u.resource, u.path, "unknown"] for u in done.unchecked]
        )

    try:
        raw = load(path)
        whole = found(raw)
    except TemplateError:
        return path.as_posix(), {"refused": 1}, []
    counts["templates"] += 1

    # --- another order
    turned = dict(reversed(raw.resources.items()))
    if (other := found(replace(raw, resources=turned))) != whole:
        lines += _differences("order", whole, other)

    # --- one value at a time
    unset = Parameter(UNSET, "String", None, (), False, _map(Type="String"), 1)
    parameters = {**raw.parameters, UNSET: unset}
    conditions = _map(
        **dict(raw.conditions), ShakenHere=_map(**{"Fn::Equals": _list(_map(Ref=UNSET), "x")})
    )
    wrong: dict[str, Any] = {
        "maybe": None,
        "unknown": _map(Ref=UNSET),
        "text": "surprise",
        "list": _list("surprise"),
        "map": _map(Surprise="surprise"),
        "empty": Map(1),
        "gone": None,
    }
    todo = [
        (name, place, way)
        for name, resource in raw.resources.items()
        for place in _places(resource.properties)
        for way in ways or wrong
        if way != "maybe" or not any(str(step).startswith(("Fn::", "Ref")) for step in place)
    ]
    if len(todo) > MOST:
        counts["left out"] += len(todo) - MOST
        todo = random.Random(path.name).sample(todo, MOST)
    for name, place, way in todo:
        counts["changes"] += 1
        properties = raw.resources[name].properties
        value = wrong[way]
        if way == "maybe":
            value = _map(
                **{"Fn::If": _list("ShakenHere", _at(properties, place), _map(Ref=NOTHING))}
            )
        changed = _changed(properties, place, value, Map, Seq)
        resources = {**raw.resources, name: replace(raw.resources[name], properties=changed)}
        try:
            now = found(
                replace(raw, resources=resources, parameters=parameters, conditions=conditions)
            )
            if way in ("unknown", "maybe"):
                lines += _surer(way, f"{name}.{'.'.join(map(str, place))}", whole, now)
        except TemplateError:
            counts["refused change"] += 1
        except Exception as error:  # a crash is what this looks for
            at, where = error.__traceback__, ""
            while at:
                code = at.tb_frame.f_code
                if "/rules/" in code.co_filename or not where:
                    where = f"{Path(code.co_filename).name}:{at.tb_lineno}"
                at = at.tb_next
            text = f"{type(error).__name__}: {error}"[:120]
            lines.append([way, f"{name}.{'.'.join(map(str, place))}", where, text])
    return path.as_posix(), dict(counts), lines


def _differences(way: str, whole: list[Any], other: list[Any]) -> Iterator[list[Any]]:
    """A finding may stand for several resources and name the first, so only rule, severity and
    number count."""
    for sign, here, there in (("-", whole, other), ("+", other, whole)):
        rest = Counter((i[0], i[-1]) for i in here) - Counter((i[0], i[-1]) for i in there)
        yield from ([way, sign, *item, number] for item, number in rest.items())


def _surer(way: str, place: str, whole: list[Any], now: list[Any]) -> Iterator[list[Any]]:
    before = Counter((item[0], item[-1]) for item in whole if item[-1] != "unknown")
    after = Counter((item[0], item[-1]) for item in now if item[-1] != "unknown")
    for (rule, severity), number in (after - before).items():
        if sum(n for (r, _), n in after.items() if r == rule) > sum(
            n for (r, _), n in before.items() if r == rule
        ):
            yield [f"surer {way}", place, rule, severity, number]


def _places(value: Any, here: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    from cfn_review.model import Map, Seq

    if here:
        yield here
    if isinstance(value, Map):
        for key, item in value.items():
            yield from _places(item, (*here, key))
    elif isinstance(value, Seq):
        for number, item in enumerate(value):
            yield from _places(item, (*here, number))


def _at(value: Any, place: tuple[Any, ...]) -> Any:
    for step in place:
        value = value[step]
    return value


def _changed(value: Any, place: tuple[Any, ...], new: Any, map_type: Any, seq_type: Any) -> Any:
    if not place:
        return new
    step, rest = place[0], place[1:]
    if isinstance(value, map_type):
        result = map_type(value.line)
        for key, item in value.items():
            if key == step:
                item = _changed(item, rest, new, map_type, seq_type)
                if item is None:
                    continue
            result.put(key, item, value.lines[key])
        return result
    items = seq_type(value.line)
    for number, (item, line) in enumerate(zip(value, value.lines, strict=True)):
        if number == step:
            item = _changed(item, rest, new, map_type, seq_type)
            if item is None:
                continue
        items.add(item, line)
    return items


def _map(**items: Any) -> Any:
    from cfn_review.model import Map

    result = Map(1)
    for key, value in items.items():
        result.put(key, value, 1)
    return result


def _list(*items: Any) -> Any:
    from cfn_review.model import Seq

    result = Seq(1)
    for item in items:
        result.add(item, 1)
    return result


if __name__ == "__main__":
    main(sys.argv[1:]) if sys.argv[1:] else sys.exit(__doc__)
