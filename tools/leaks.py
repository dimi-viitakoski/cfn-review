"""Put a marked value in every place that may hold a secret, and look for it in every report.

    docker compose run --rm -T --entrypoint python test tools/leaks.py FOLDER...

For development only. Prints each place in a report that shows a marked value.
"""

import contextlib
import io
import re
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from itertools import product
from pathlib import Path

MARK = "Zx9Canary4Qw"
WORDS = r"(?:password|passwd|pwd|secret|token|credential|api_?key|private_?key|access_?key)"
NAMED = re.compile(
    rf"""^(\s*(?:-\s+)?["']?[\w-]*{WORDS}[\w-]*["']?\s*:\s*)(["']?)([^\s"'!{{\[|>&*#][^"'#{{]*?)\2(,?\s*)$""",
    re.IGNORECASE,
)
"""`DbPassword: value` on one line, also in JSON."""
DEFAULT = re.compile(r"""^(\s*["']?Default["']?\s*:\s*)(["']?)([^\s"'].*?)\2(,?\s*)$""")
NAME_LINE = re.compile(
    rf"""["']?Name["']?\s*:\s*["']?[\w-]*{WORDS}[\w-]*["']?,?\s*$""", re.IGNORECASE
)
VALUE_LINE = re.compile(r"""^(\s*["']?Value["']?\s*:\s*)(["']?)([^\s"'!{\[].*?)\2(,?\s*)$""")
IN_TEXT = re.compile(rf"({WORDS}\s*[=:]\s*)([^\s\"',;$<{{}}()\[\]]{{4,}})", re.IGNORECASE)
IN_URL = re.compile(r"(://[^:/\s\"'$]+:)([^@/\s\"'$]+)(@)")
FORMS = ("json", "markdown", "html", "sarif", "summary")


def mark(text: str) -> tuple[str, int]:
    lines, count = text.split("\n"), 0
    secret_block = -1
    for number, line in enumerate(lines):
        depth = len(line) - len(line.lstrip())
        if re.match(rf"""\s*["']?[\w-]*{WORDS}[\w-]*["']?\s*:\s*\{{?\s*$""", line, re.IGNORECASE):
            secret_block = depth
        elif line.strip() and depth <= secret_block:
            secret_block = -1
        new = line
        if secret_block >= 0 and DEFAULT.match(line):
            new = DEFAULT.sub(rf"\g<1>\g<2>{MARK}\g<2>\g<4>", line)
        elif number and NAME_LINE.search(lines[number - 1]) and VALUE_LINE.match(line):
            new = VALUE_LINE.sub(rf"\g<1>\g<2>{MARK}\g<2>\g<4>", line)
        elif NAMED.match(line):
            new = NAMED.sub(rf"\g<1>\g<2>{MARK}\g<2>\g<4>", line)
        else:
            new = IN_URL.sub(rf"\g<1>{MARK}\g<3>", IN_TEXT.sub(rf"\g<1>{MARK}", line))
        count += new != line
        lines[number] = new
    return "\n".join(lines), count


def look(source: str) -> tuple[int, list[tuple[str, str]]]:
    from cfn_review.cli import main

    text, count = mark(Path(source).read_text("utf-8", "replace"))
    found = []
    if not count:
        return 0, []
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "t.yaml"
        path.write_text(text, "utf-8")
        # Two of the same are a project too: names clash, and imports fit or almost fit.
        (Path(folder) / "two").mkdir()
        for name in ("one.yaml", "two.yaml"):
            (Path(folder) / "two" / name).write_text(text, "utf-8")
        given = [[str(path)], [str(path.parent / "two")], [str(path), "--param", f"No={MARK}"]]
        for arguments, form in product(given, FORMS):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                main([*arguments, "--format", form])
            for line in out.getvalue().split("\n"):
                if MARK in line:
                    spot = line.index(MARK)
                    found.append((form, line[max(0, spot - 90) : spot + 30].strip()))
    return count, found


if __name__ == "__main__":
    kinds = (".yaml", ".yml", ".template", ".json")
    files = [
        str(p)
        for f in sys.argv[1:]
        for p in Path(f).rglob("*")
        if p.suffix in kinds and p.is_file()
    ]
    marked = places = 0
    shown: Counter[str] = Counter()
    example: dict[str, str] = {}
    with ProcessPoolExecutor(4) as pool:
        for file, (count, found) in zip(files, pool.map(look, files, chunksize=10), strict=True):
            marked, places = marked + bool(count), places + count
            for form, text in found:
                key = re.sub(r"[A-Z]\w+|\d+", "_", text)[-70:]
                shown[key] += 1
                example.setdefault(key, f"{form} | {text} | {file}")
    print(f"{len(files)} files, {marked} with marks, {places} marks")
    for key, number in shown.most_common(25):
        print(number, "|", example[key])
