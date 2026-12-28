"""Damage templates at random, and look for anything that isn't a review or a clear refusal.

    docker compose run --rm -T --entrypoint python test tools/fuzz.py SECONDS SEED FOLDER...

For development only. Prints one line for each kind of failure, with the seed that repeats it.
"""

import contextlib
import io
import json
import random
import re
import shutil
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from html.parser import HTMLParser
from pathlib import Path

ODD = [
    "", " ", "null", "~", "[]", "{}", "[[]]", "-1", "0", "99999999999999999999", "1.5e999", "true",
    "'*'", "!Ref Nope", "!Ref AWS::NoValue", "!GetAtt A", "!GetAtt A.B.C", "!Sub '${'", "!Sub 5",
    "!Sub ['${A}', 5]", "!Join [1, 2]", "!Join ['', !Ref X]", "!Select [9, [a]]", "!Split [',', 5]",
    "!If [Nope, a, b]", "!If [a]", "!FindInMap [a, b, c]", "!Cidr [x, 1, 2]", "!GetAZs ''",
    "!ImportValue {a: b}", "{'Fn::If': 3}", "{'Fn::GetAtt': []}", "'{{resolve:ssm:x}}'",
    "'<script>alert(1)</script>'", "'\\u202e\\x1b[2J'", "'::error::x'", "[{a: [{b: c}]}]",
]  # fmt: skip


class Balanced(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.open: list[str] = []

    def handle_starttag(self, tag: str, attrs: object) -> None:
        if tag == "script":
            raise ValueError("a script in the page")
        if tag not in ("meta", "br"):
            self.open.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if self.open.pop() != tag:
            raise ValueError(f"</{tag}> closes something else")


def damage(text: str, dice: random.Random) -> str:
    lines = text.split("\n")
    for _ in range(dice.choice((1, 1, 2, 5, 20))):
        place = dice.randrange(len(lines))
        line = lines[place]
        kind = dice.randrange(8)
        if kind <= 2 and ":" in line:  # another value
            lines[place] = line[: line.index(":") + 1] + " " + dice.choice(ODD)
        elif kind == 3:
            del lines[place : place + dice.randrange(1, 4)]
            lines = lines or [""]
        elif kind == 4:  # a line somewhere else
            lines.insert(place, dice.choice(lines))
        elif kind == 5:  # deeper or less deep
            lines[place] = "  " + line if dice.random() < 0.5 else line[2:]
        elif kind == 6 and line:
            spot = dice.randrange(len(line))
            lines[place] = line[:spot] + dice.choice("{}[]:'\"&*!|>%@`\t\0é$,-#") + line[spot + 1 :]
        else:  # a name that something else uses
            words = re.findall(r"\w{4,}", line)
            if words:
                other = re.findall(r"\w{4,}", dice.choice(lines)) or ["x"]
                lines[place] = line.replace(dice.choice(words), dice.choice(other))
    return "\n".join(lines)


def projects_in(files: list[str]) -> list[str]:
    """Folders with a few templates that import from each other or contain each other."""
    inside: dict[Path, list[Path]] = {}
    for path in map(Path, files):
        inside.setdefault(path.parent, []).append(path)
    return [
        str(folder)
        for folder, paths in sorted(inside.items())
        if 2 <= len(paths) <= 12
        and sum(1 for _ in folder.iterdir()) <= 20
        and any(
            word in p.read_text("utf-8", "replace")
            for p in paths
            for word in ("ImportV", "TemplateU")
        )
    ]


def attack(job: tuple[int, float, list[str], list[str]]) -> tuple[Counter[str], dict[str, str]]:
    from cfn_review.cli import main

    seed, seconds, files, projects = job
    count: Counter[str] = Counter()
    failures: dict[str, str] = {}
    end = time.time() + seconds
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "t.yaml"
        while time.time() < end:
            seed += 1
            dice = random.Random(seed)
            source = dice.choice(files)
            text = damage(Path(source).read_text("utf-8", "replace"), dice)
            path.write_text(text, "utf-8")
            target = path
            if projects and dice.random() < 0.6:  # one damaged file in a project of several
                target, source = Path(folder) / "project", dice.choice(projects)
                shutil.rmtree(target, ignore_errors=True)
                target.mkdir()
                for file in filter(Path.is_file, Path(source).iterdir()):
                    shutil.copy(file, target)
                victim = dice.choice(sorted(p for p in target.rglob("*") if p.is_file()))
                victim.write_text(damage(victim.read_text("utf-8", "replace"), dice), "utf-8")
            form = dice.choice(("json", "json", "html", "markdown", "sarif", "summary"))
            out, err = io.StringIO(), io.StringIO()
            start = time.time()
            what = ""
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = main([str(target), "--format", form, "--time-limit", "20"])
                count[f"exit {code}"] += 1
                shown = out.getvalue()
                if "stopped after" in err.getvalue() or time.time() - start > 5:
                    what = "slow"
                elif code < 2 and form in ("json", "sarif"):
                    document = json.loads(shown)
                    if form == "json" and document["failed_rules"]:
                        what = str(document["failed_rules"][0])
                    elif (
                        form == "sarif"
                        and not document["runs"][0]["invocations"][0]["executionSuccessful"]
                    ):
                        what = "a rule failed"
                elif code < 2 and "mistake in this" in shown:
                    what = "a rule failed"
                elif code < 2 and form == "html":
                    Balanced().feed(shown)
                if not what and any(c in shown + err.getvalue() for c in "\x1b\u202e"):
                    what = "a control character in the report"
            except Exception as error:
                last = error.__traceback__
                while last and last.tb_next:
                    last = last.tb_next
                spot = f"{last.tb_frame.f_code.co_filename}:{last.tb_lineno}" if last else ""
                what = f"{type(error).__name__} at {spot}"
            if what:
                count["failures"] += 1
                failures.setdefault(what, f"seed {seed}, {source}, {form}")
    return count, failures


def run(seconds: float, seed: int, folders: list[str]) -> None:
    kinds = (".yaml", ".yml", ".template", ".json")
    files = sorted(
        str(p) for f in folders for p in Path(f).rglob("*") if p.suffix in kinds and p.is_file()
    )
    projects = projects_in(files)
    jobs = [(seed + worker * 10_000_000, seconds, files, projects) for worker in range(4)]
    total: Counter[str] = Counter()
    with ProcessPoolExecutor(4) as pool:
        for count, failures in pool.map(attack, jobs):
            total += count
            for what, where in failures.items():
                print(what, "|", where)
    print(f"{len(files)} files, {len(projects)} projects", dict(total))


if __name__ == "__main__":
    run(float(sys.argv[1]), int(sys.argv[2]), sys.argv[3:])
