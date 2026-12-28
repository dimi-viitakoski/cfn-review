"""Break the rules on purpose, one small change at a time. Do their own templates notice?

    docker compose run --rm -T --entrypoint python test tools/mutate.py SAMPLES [MODULE...]

For development only. A change that no test template notices, but that gives another result for the
samples, shows something that matters and isn't tested. For those, all tests run, and what still
nobody notices is printed. MODULE is such as `rules.sec_001`, or `shared` for what rules share.
"""

import ast
import contextlib
import copy
import hashlib
import importlib
import itertools
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from types import FunctionType, ModuleType
from typing import Any

ROOT = Path(__file__).parent.parent
SHARED = (
    "given", "ingress", "jobs", "lake", "lambdas", "managed", "network", "own_jobs", "permissions",
    "reach", "statements", "uses", "websites", "workers",
)  # fmt: skip
SWAPS: dict[type, type] = {
    ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In,
    ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE,
    ast.GtE: ast.Gt, ast.And: ast.Or, ast.Or: ast.And,
}  # fmt: skip
MOST_SAMPLES = 700


class Late(Exception):
    pass


def changes(tree: ast.Module) -> Iterator[tuple[str, int, ast.Module]]:
    """The module with one thing changed, what it was, and the line."""
    nodes = [node for node in ast.walk(tree) if hasattr(node, "lineno")]
    for index, node in enumerate(nodes):
        count = len(node.ops) if isinstance(node, ast.Compare) else 1
        for which in range(count):
            new = copy.deepcopy(tree)
            twin: Any = [n for n in ast.walk(new) if hasattr(n, "lineno")][index]
            if what := _change(twin, which):
                yield what, node.lineno, new


def _change(node: Any, which: int) -> str:
    if isinstance(node, ast.Compare):
        old = type(node.ops[which])
        node.ops[which] = SWAPS[old]()
        return f"{old.__name__} -> {SWAPS[old].__name__}"
    if isinstance(node, ast.BoolOp):
        old = type(node.op)
        node.op = SWAPS[old]()
        return f"{old.__name__} -> {SWAPS[old].__name__}"
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        node.op, node.operand = ast.Not(), ast.UnaryOp(ast.Not(), node.operand)
        ast.fix_missing_locations(node)
        return "not removed"
    if isinstance(node, ast.If):
        node.test = ast.copy_location(ast.Constant(False), node.test)
        return "if never true"
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        node.value = not node.value
        return f"{not node.value} -> {node.value}"
    if isinstance(node, ast.Constant) and type(node.value) is int:
        node.value += 1
        return f"{node.value - 1} -> {node.value}"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        other = {"all_of": "any_of", "any_of": "all_of", "any": "all", "all": "any"}
        if node.func.id in other:
            old_name, node.func.id = node.func.id, other[node.func.id]
            return f"{old_name} -> {node.func.id}"
    return ""


def functions(module: ModuleType) -> dict[str, FunctionType]:
    return {
        name: item
        for name, item in vars(module).items()
        if isinstance(item, FunctionType) and item.__module__ == module.__name__
    }


@contextlib.contextmanager
def broken(module: ModuleType, tree: ast.Module) -> Iterator[bool]:
    """The functions of the module do something else for a moment."""
    # In a namespace of its own: only the code of the functions is taken from it.
    space = dict(vars(module))
    try:
        exec(compile(tree, str(module.__file__), "exec"), space)
    except Exception:
        yield False  # it doesn't even load
        return
    before = {name: item.__code__ for name, item in functions(module).items()}
    for name, item in functions(module).items():
        new = space.get(name)
        if isinstance(new, FunctionType) and new.__code__.co_freevars == item.__code__.co_freevars:
            item.__code__ = new.__code__
    try:
        yield True
    finally:
        for name, item in functions(module).items():
            item.__code__ = before[name]


def look(rules: list[Any], architectures: list[Any]) -> list[Any]:
    from cfn_review.engine import review

    found = []
    for name, architecture in architectures:
        architecture._worked_out.clear()
        result = review(name, architecture, rules, go_on=True)
        found.append(
            (
                sorted((f.identity, f.severity.value, f.line) for f in result.findings),
                sorted((u.rule.id, u.resource, u.path) for u in result.unchecked),
                len(result.crashes),
            )
        )
    return found


def load_all(paths: list[Path]) -> list[Any]:
    from cfn_review.join import join
    from cfn_review.project import open_project
    from cfn_review.resolve import resolve
    from cfn_review.scenarios import build_scenario
    from cfn_review.stack_list import from_arguments
    from cfn_review.template import load

    done = []
    for path in paths:
        with contextlib.suppress(Exception):
            if path.is_dir():
                done.append((str(path), join(open_project(path).given)))
            elif nested := sorted((path.parent / "nested").glob("*.yaml")):
                done.append((str(path), join(from_arguments([str(p) for p in (path, *nested)]))))
            else:
                template = load(path)
                done.append((str(path), resolve(template, build_scenario(template))))
    return done


def one(job: tuple[str, list[str]]) -> tuple[str, Counter[str], list[tuple[int, str]]]:
    from cfn_review.engine import find_rules

    def late(*_: Any) -> None:
        raise Late

    name, samples = job
    signal.signal(signal.SIGALRM, late)
    module = importlib.import_module(f"cfn_review.{name}")
    source = Path(str(module.__file__)).read_text()
    every = find_rules()
    if name.startswith("rules."):
        rules = [r for r in every if r.id == name[6:].upper().replace("_", "-")]
        folders = [ROOT / "tests" / "rules" / rules[0].id]
    else:
        rules, folders = every, sorted((ROOT / "tests" / "rules").iterdir())
    own = [
        ([r for r in rules if r.id == f.name], load_all(sorted(f.glob("*.yaml")))) for f in folders
    ]
    real = load_all([Path(p) for p in samples])
    right = [look(r, a) for r, a in own]
    usual = look(rules, real)
    count: Counter[str] = Counter()
    missed = []
    for index, (what, line, tree) in enumerate(changes(ast.parse(source))):
        with broken(module, tree) as works:
            if not works:
                continue
            count["changes"] += 1
            try:
                signal.setitimer(signal.ITIMER_REAL, 20)
                noticed = any(look(r, a) != ok for (r, a), ok in zip(own, right, strict=True))
                if noticed:
                    count["noticed"] += 1
                elif (now := look(rules, real)) != usual:
                    count["missed"] += 1
                    different = [p for (p, _), a, b in zip(real, usual, now, strict=True) if a != b]
                    code = source.splitlines()[line - 1].strip()[:80]
                    missed.append(
                        (index, f"{name}:{line} {what} | {code} | {len(different)} samples")
                    )
                else:
                    count["no effect seen"] += 1
            except Late:
                count["noticed"] += 1
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    return name, count, missed


def survives(job: tuple[str, int, str]) -> bool:
    """Whether all tests pass although the module is broken."""
    name, index, _ = job
    source = Path(ROOT, "cfn_review", *name.split(".")).with_suffix(".py").read_text()
    _, _, tree = next(itertools.islice(changes(ast.parse(source)), index, None))
    return tests_pass(name, ast.unparse(tree))


def tests_pass(name: str, source: str) -> bool:
    """All tests, in a copy of the project where this module has other code."""
    with tempfile.TemporaryDirectory() as folder:
        for part in ("cfn_review", "tests", "tools", "examples", "docs"):
            shutil.copytree(ROOT / part, Path(folder) / part)
        for file in ROOT.iterdir():
            if file.is_file():
                shutil.copy(file, folder)
        Path(folder, "cfn_review", *name.split(".")).with_suffix(".py").write_text(source)
        run = [sys.executable, "-m", "pytest", "-x", "-q"]
        run += ["--ignore=tests/test_quality.py", "--ignore=tests/test_shaken.py", "tests"]
        # Without this path, the tests would use the original code and notice nothing.
        paths = os.environ | {"PYTHONPATH": folder}
        done = subprocess.run(run, cwd=folder, env=paths, capture_output=True, timeout=300)
        return done.returncode == 0


def check_this_tool() -> None:
    """A tool that looks for gaps in tests must not have one itself."""
    source = (ROOT / "cfn_review" / "network.py").read_text()
    if not tests_pass("network", source):
        sys.exit("the tests fail in a copy where nothing is broken")
    if tests_pass("network", source + "\nraise RuntimeError\n"):
        sys.exit("the tests don't use the code of the copy")


def main(folder: str, names: list[str]) -> None:
    check_this_tool()
    rules = sorted(p.stem for p in (ROOT / "cfn_review" / "rules").glob("*_*.py"))
    names = names or [f"rules.{r}" for r in rules if not r.startswith("__")]
    if names == ["shared"]:
        names = list(SHARED)
    files = [p for p in Path(folder).rglob("*") if p.suffix in (".yaml", ".yml", ".json")]
    files.sort(key=lambda p: hashlib.md5(str(p).encode()).hexdigest())
    samples = [str(p) for p in files if p.is_file()][:MOST_SAMPLES]
    random.Random(1).shuffle(names)  # large and small ones mixed, so that no worker waits long
    total: Counter[str] = Counter()
    doubtful = []
    with ProcessPoolExecutor(4) as pool:
        for name, count, missed in pool.map(one, [(name, samples) for name in names]):
            total += count
            doubtful += [(name, index, text) for index, text in missed]
        print(dict(total), flush=True)
        for (_, _, text), alive in zip(doubtful, pool.map(survives, doubtful), strict=True):
            if alive:
                print(text, flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
