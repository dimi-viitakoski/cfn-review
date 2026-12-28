"""Review every sample template, and compare the result with an earlier run.

    docker compose run --rm -T --entrypoint python test tools/sweep.py run samples > new.jsonl
    python3 tools/sweep.py compare old.jsonl new.jsonl

For development only: the tool itself never uses this. Keep the results in `samples/`, which git
ignores.
"""

import json
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

SUFFIXES = (".yaml", ".yml", ".json", ".template")


def run(folders: list[str], profile: str) -> None:
    files = sorted(p for folder in folders for p in Path(folder).rglob("*") if p.is_file())
    paths = [p for p in files if p.suffix in SUFFIXES]
    with ProcessPoolExecutor(max_workers=4) as pool:
        for result in pool.map(partial(review_twice, profile=profile), paths, chunksize=20):
            print(json.dumps(result))


def review_twice(path: Path, profile: str) -> dict[str, Any]:
    # Imported here, so `compare` also works on a computer without the tool's packages.
    from cfn_review.engine import review, rules_for
    from cfn_review.model import Review
    from cfn_review.resolve import resolve
    from cfn_review.scenarios import build_scenario
    from cfn_review.template import TemplateError, load

    rules = rules_for(profile)

    def look() -> Review:
        template = load(path)
        return review(path.name, resolve(template, build_scenario(template)), rules)

    started = time.perf_counter()
    result: dict[str, Any] = {"file": path.as_posix()}
    try:
        found = look()
        result["same_twice"] = found == look()
        result["findings"] = [[*f.identity, f.severity.value] for f in found.findings]
        result["unchecked"] = [[u.rule.id, u.resource, u.path] for u in found.unchecked]
    except TemplateError as error:
        result["refused"] = str(error)
    except Exception as error:  # a crash is what this looks for
        result["crash"] = f"{type(error).__name__}: {error}"
    result["seconds"] = round(time.perf_counter() - started, 3)
    return result


def compare(old_file: str, new_file: str) -> int:
    """Show what changed. Returns 1 when a template crashed or gave two different answers."""
    old, new = _read(old_file), _read(new_file)
    broken = [f"{name}: {r['crash']}" for name, r in new.items() if "crash" in r]
    broken += [f"{name}: two different answers" for name, r in new.items() if _differs(r)]
    reviewed = sum("findings" in r for r in new.values())
    refused = sum("refused" in r for r in new.values())
    slowest = max((r["seconds"] for r in new.values()), default=0)
    print(f"{reviewed} reviewed, {refused} refused, slowest {slowest} s, {len(broken)} broken")
    print("\n".join(broken))
    before, after = _results(old), _results(new)
    for sign, results in (("+", after - before), ("-", before - after)):
        counts = Counter((rule, result) for _, rule, _, _, result in results)
        for (rule, result), count in sorted(counts.items()):
            files = sorted({x[0] for x in results if (x[1], x[4]) == (rule, result)})
            print(f"{sign}{count} {rule} {result}: {', '.join(files[:3])}")
    return 1 if broken else 0


def _read(file: str) -> dict[str, dict[str, Any]]:
    lines = Path(file).read_text(encoding="utf-8").splitlines()
    return {result["file"]: result for result in map(json.loads, lines)}


def _differs(result: dict[str, Any]) -> bool:
    return result.get("same_twice") is False


def _results(run: dict[str, dict[str, Any]]) -> set[tuple[str, str, str, str, str]]:
    found = {(name, *f) for name, r in run.items() for f in r.get("findings", [])}
    return found | {
        (name, *u, "unknown") for name, r in run.items() for u in r.get("unchecked", [])
    }


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["run", "--profile", name, *folders] if folders:
            run(folders, name)
        case ["run", *folders] if folders:
            run(folders, "production")
        case ["compare", old_file, new_file]:
            sys.exit(compare(old_file, new_file))
        case _:
            sys.exit(__doc__)
