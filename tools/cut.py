"""Cut every sample template into two stacks, join them again, and compare with the whole.

    docker compose run --rm -T --entrypoint python test tools/cut.py samples > cut.jsonl

For development only. What it expects:
- `named`: one stack with a name gives exactly the findings of the template alone.
- `nested`: two halves under one parent give the same findings, or fewer that are less certain.
- `exports`: the same with exports, where something else may use a value too, so less is certain.
- `half`: a finding in one half alone is also true for the whole.
Prints one line for each difference: file, way, `+` or `-`, rule, resource, path, severity.
"""

import json
import re
import sys
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

SUFFIXES = (".yaml", ".yml", ".json", ".template")
NAME = "user-dlq-secret"
"""Contains words that rules look for in names: the name of a stack must not matter to them."""


def main(folders: list[str]) -> None:
    files = sorted(p for folder in folders for p in Path(folder).rglob("*") if p.is_file())
    paths = [p for p in files if p.suffix in SUFFIXES]
    total: Counter[str] = Counter()
    with ProcessPoolExecutor(max_workers=4) as pool:
        for path, counts, lines in pool.map(look, paths, chunksize=20):
            total.update(counts)
            for line in lines:
                print(json.dumps([path, *line]))
    print(dict(total), file=sys.stderr)


def look(path: Path) -> tuple[str, dict[str, int], list[Any]]:
    from cfn_review.engine import review, rules_for
    from cfn_review.join import join
    from cfn_review.model import Architecture
    from cfn_review.resolve import resolve
    from cfn_review.sam import expand
    from cfn_review.scenarios import build_scenario
    from cfn_review.template import TemplateError, load

    rules = rules_for("production")

    def found(architecture: Architecture) -> dict[tuple[str, str, str], str]:
        result = review("t", architecture, rules)
        seen = {
            (u.rule.id, u.resource.rpartition("/")[2], u.path): "unknown" for u in result.unchecked
        }
        return seen | {
            (f.rule.id, f.resource.rpartition("/")[2], f.path): f.severity.value
            for f in result.findings
        }

    file = path.as_posix()
    try:
        template = expand(load(path))
        whole = found(resolve(template, build_scenario(template)))
    except TemplateError:
        return file, {"refused": 1}, []
    lines: list[Any] = []

    def compare(way: str, work: Callable[[], dict[tuple[str, str, str], str]]) -> None:
        try:
            other = work()
        except Exception as error:  # a crash is part of what this looks for
            lines.append([way, "!", f"{type(error).__name__}: {error}"])
            return
        if way.endswith("half"):
            other = {k: v for k, v in other.items() if v != "unknown"}
            lines.extend([way, "+", *k, v] for k, v in other.items() if whole.get(k) != v)
            return
        lines.extend([way, "+", *k, v] for k, v in other.items() if whole.get(k) != v)
        lines.extend([way, "-", *k, v] for k, v in whole.items() if other.get(k) != v)

    from cfn_review.join import GivenStack

    compare("named", lambda: found(join([GivenStack(NAME, template, "t.yaml")])))
    for natural in (False, True):
        if len(set(sides(template, natural).values())) < 2:
            continue
        kind = "network " if natural else ""
        for way in ("nested", "exports"):
            stacks = cut(template, way, natural)
            compare(kind + way, lambda stacks=stacks: found(join(stacks)))  # type: ignore[misc]
        for stack in stacks[:2]:
            half = stack.template
            compare(f"{kind}half", lambda half=half: found(resolve(half, build_scenario(half))))  # type: ignore[misc]
    return file, {"reviewed": 1}, lines


NETWORK = re.compile(
    r"AWS::EC2::(VPC|Subnet|Route|InternetGateway|NatGateway|EIP|NetworkAcl|EgressOnly|FlowLog)"
)


def sides(template: Any, natural: bool) -> dict[str, int]:
    """Every second resource to the other stack, which cuts most links. Or, as people do it, the
    network in one stack and everything else in the other."""
    if natural:
        return {n: int(bool(NETWORK.match(r.type))) for n, r in template.resources.items()}
    return {name: number % 2 for number, name in enumerate(template.resources)}


def cut(template: Any, way: str, natural: bool) -> list[Any]:
    from cfn_review.join import GivenStack
    from cfn_review.model import Map
    from cfn_review.template import Parameter, RawResource

    side = sides(template, natural)
    needed: list[dict[str, str]] = [{}, {}]
    halves = []
    for here in (0, 1):
        cutter = _Cutter(side, here, needed[here], way)
        halves.append(
            replace(
                template,
                resources={
                    n: replace(
                        r,
                        properties=cutter.copy(r.properties),
                        update_policy=cutter.copy(r.update_policy),
                        waits_for=frozenset(w for w in r.waits_for if side.get(w, here) == here),
                    )
                    for n, r in template.resources.items()
                    if side[n] == here
                },
                outputs=cutter.copy(template.outputs) if here == 0 else Map(1),
            )
        )
    for here in (0, 1):
        half, other = halves[here], needed[1 - here]
        outputs, parameters = cutter.copy_plain(half.outputs), dict(half.parameters)
        for alias, target in other.items():
            body = _map(Value=_map(**{"Fn::GetAtt" if "." in target else "Ref": target}))
            if way == "exports":
                body.put("Export", _map(Name=alias), 1)
            outputs.put(alias, body, 1)
        if way == "nested":
            for alias in needed[here]:
                parameters[alias] = Parameter(
                    alias, "String", None, (), False, _map(Type="String"), 1
                )
        halves[here] = replace(half, outputs=outputs, parameters=parameters)
    given = [GivenStack(x, half, f"{x}.yaml") for x, half in zip("ab", halves, strict=True)]
    if way == "exports":
        return given
    # The parent has the parameters too, so both halves see the same values.
    parent = {}
    handed = {n: p for n, p in template.parameters.items() if p.default is None}
    for here, letter in enumerate("ab"):
        values = Map(1)
        for name in handed:
            values.put(name, _map(Ref=name), 1)
        for alias in needed[here]:
            values.put(alias, _map(**{"Fn::GetAtt": f"{'BA'[here]}.Outputs.{alias}"}), 1)
        properties = _map(TemplateURL=f"https://example/{letter}.yaml", Parameters=values)
        kind = "AWS::CloudFormation::Stack"
        parent[letter.upper()] = RawResource(
            letter.upper(),
            kind,
            None,
            properties,
            1,
            waits_for=frozenset("BA"[here] if needed[here] else ""),
        )
    top = replace(
        template,
        parameters=handed,
        conditions=Map(1),
        outputs=Map(1),
        resources=parent,
        generated={},
    )
    return [*given, GivenStack("top", top, "top.yaml")]


class _Cutter:
    def __init__(self, side: dict[str, int], here: int, needed: dict[str, str], way: str) -> None:
        self.side, self.here, self.needed, self.way = side, here, needed, way

    def far(self, target: str) -> bool:
        return self.side.get(target.split(".")[0], self.here) != self.here

    def alias(self, target: str) -> str:
        name = "Far" + target.replace(".", "Dot").replace(":", "Colon")
        self.needed[name] = target
        return name

    def link(self, target: str) -> Any:
        return _map(**{"Fn::ImportValue" if self.way == "exports" else "Ref": self.alias(target)})

    def copy_plain(self, value: Any) -> Any:
        return self._copy(value, lambda v: v)

    def _copy(self, value: Any, inner: Callable[[Any], Any]) -> Any:
        from cfn_review.model import Map, Seq

        if isinstance(value, Map):
            result = Map(value.line)
            for key, item in value.items():
                result.put(key, inner(item), value.lines[key])
            return result
        if isinstance(value, Seq):
            items = Seq(value.line)
            for item, line in zip(value, value.lines, strict=True):
                items.add(inner(item), line)
            return items
        return value

    def copy(self, value: Any) -> Any:
        from cfn_review.model import Map, Seq
        from cfn_review.template import PLACEHOLDER

        if isinstance(value, Map) and len(value) == 1:
            [(key, item)] = value.items()
            if key == "Ref" and isinstance(item, str) and self.far(item):
                return self.link(item)
            if key == "Fn::GetAtt":
                target = item
                if isinstance(item, Seq) and all(isinstance(part, str) for part in item):
                    target = ".".join(item)
                if isinstance(target, str) and self.far(target):
                    return self.link(target)
            if key == "Fn::Sub":
                text = item[0] if isinstance(item, Seq) and item else item
                own = self.copy(item[1]) if isinstance(item, Seq) and len(item) > 1 else Map(1)
                if isinstance(text, str) and isinstance(own, Map):
                    for name in PLACEHOLDER.findall(text):
                        if name.strip() not in own and self.far(name.strip()):
                            alias = self.alias(name.strip())
                            text = text.replace(f"${{{name}}}", f"${{{alias}}}")
                            own.put(alias, self.link(name.strip()), 1)
                    both = Seq(value.line)
                    both.add(text, value.line)
                    both.add(own, value.line)
                    return _map(**{"Fn::Sub": both if own else text})
        return self._copy(value, self.copy)


def _map(**items: Any) -> Any:
    from cfn_review.model import Map

    result = Map(1)
    for key, value in items.items():
        result.put(key, value, 1)
    return result


if __name__ == "__main__":
    main(sys.argv[1:]) if sys.argv[1:] else sys.exit(__doc__)
