"""Write the generated files again, after a change to a rule: the example reports in
examples/reports/ and tests/fixtures/, the list of types that the rules know, and the end of
docs/rules.md.

    docker compose run --rm -T --entrypoint python test tools/regen.py --types |
        python3 -I tools/regen.py --write
    docker compose run --rm -T --entrypoint python test tools/regen.py |
        python3 -I tools/regen.py --write

Then read `git diff` line by line: every difference must be meant.
"""

import io
import json
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
KNOWN = "cfn_review/known_types.json"
RULES = "docs/rules.md"
MARK = "<!-- tools/regen.py writes the rest of this page -->\n"


def render_all() -> dict[str, str]:
    from cfn_review.engine import review, rules_for
    from cfn_review.report import markdown
    from cfn_review.resolve import resolve
    from cfn_review.scenarios import build_scenario
    from cfn_review.template import load

    reports = {}
    for path in sorted(FIXTURES.glob("weak-*.yaml")):
        template = load(path)
        architecture = resolve(template, build_scenario(template))
        found = review(path.name, architecture, rules_for("production"))
        reports[f"tests/fixtures/{path.stem}.md"] = markdown.render(found)
    return reports


def render_examples() -> dict[str, str]:
    """The reports that people can read without the tool, made with its own command line."""
    from cfn_review.cli import main

    os.chdir(ROOT)  # because a report names the files as they are given
    reports = {}
    for project in ("shop", "stacks"):
        for form, ending in (("html", "html"), ("markdown", "md")):
            with redirect_stdout(io.StringIO()) as page:
                main([f"examples/{project}", "--format", form])
            reports[f"examples/reports/{project}.{ending}"] = page.getvalue()
    return reports


def render_known_types() -> str:
    sys.path.insert(0, str(ROOT / "tools"))
    from known_types import known_types

    return json.dumps(known_types(), indent=1) + "\n"


def render_coverage() -> str:
    from cfn_review.engine import rules_for
    from cfn_review.report import coverage

    by_hand = (ROOT / RULES).read_text(encoding="utf-8").partition(MARK)[0]
    title, _, rest = coverage.markdown(rules_for("production")).partition("\n")
    assert title.startswith("# ")
    rest = rest.replace("\n## ", "\n### ")
    return f"{by_hand}{MARK}\n## Supported resource types\n{rest}"


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:  # the container can't write here
        for name, text in json.load(sys.stdin).items():
            (ROOT / name).write_text(text, encoding="utf-8")
    elif sys.argv[1:] == ["--types"]:  # first, because the other files depend on it
        print(json.dumps({KNOWN: render_known_types()}))
    else:
        page = {RULES: render_coverage()}
        print(json.dumps({**render_all(), **render_examples(), **page}))
