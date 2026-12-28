"""The code is tidy and typed, and what we tell people to write is valid CloudFormation."""

import re
import subprocess
import sys
from pathlib import Path
from runpy import run_path

import pytest

from cfn_review import __version__
from cfn_review.coverage import known_types
from cfn_review.engine import find_rules, rules_for
from cfn_review.model import Rule

ROOT = Path(__file__).parent.parent
RULE_TEMPLATES = ROOT / "tests" / "rules"


def passes(*command: str) -> None:
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    if result.returncode:
        pytest.fail(result.stdout + result.stderr, pytrace=False)


def test_ruff_finds_no_mistakes() -> None:
    passes("ruff", "check", ".")


def test_the_code_is_formatted() -> None:
    passes("ruff", "format", "--diff", ".")


def test_the_types_are_right() -> None:
    passes(sys.executable, "-m", "mypy")


def test_good_templates_are_valid_cloudformation() -> None:
    good = [*RULE_TEMPLATES.glob("*/good.yaml"), *(ROOT / "tests" / "stacks").glob("*.yaml")]
    templates = sorted(str(path) for path in good)
    assert templates
    passes("cfn-lint", "--", *templates)


@pytest.mark.parametrize("rule", find_rules(), ids=lambda rule: rule.id)
def test_the_suggested_fix_is_used_in_the_good_template(rule: Rule) -> None:
    """So the fix is checked by cfn-lint too, and shown not to trigger the rule."""
    good = (RULE_TEMPLATES / rule.id / "good.yaml").read_text()
    lines = rule.example.strip("\n").splitlines()
    indented = ["\n".join(" " * width + line for line in lines) for width in range(0, 13, 2)]
    assert any(f"\n{block}\n" in good for block in indented)


def test_the_readme_gives_the_right_number_of_rules() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"[{len(rules_for('production'))} rules](docs/rules.md)" in text
    types = sum(bool(ids) for ids in known_types().values())
    assert f"[{types} types of resources]" in text


def test_every_rule_is_in_the_list() -> None:
    text = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| `([A-Z]+-\d+)` \| (.+) \|$", text, re.M)
    assert sorted(rows) == sorted((rule.id, rule.title) for rule in find_rules())


def test_links_between_documents_work() -> None:
    for page in [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), ROOT / "examples/README.md"]:
        text = page.read_text(encoding="utf-8")
        for target, place in re.findall(r"\]\((?!https?:)([^)#]*)#?([^)]*)\)", text):
            goal = page.parent / target if target else page
            assert goal.exists(), f"{page.name}: {target}"
            if place:
                headings = re.findall(r"^#+ (.+)", goal.read_text(encoding="utf-8"), re.M)
                names = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
                assert place in names, f"{page.name}: {target}#{place}"


def test_the_pictures_are_up_to_date() -> None:
    draw = run_path(str(ROOT / "tools" / "pictures.py"))["render_all"]
    images = ROOT / "docs" / "images"
    assert {path.name: path.read_text(encoding="utf-8") for path in images.glob("*.svg")} == draw()


def test_the_version_is_the_same_everywhere() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    newest = re.search(r"^## (\d+\.\d+\.\d+)", changelog, re.MULTILINE)
    workflow = (ROOT / "examples" / "github-actions.yml").read_text(encoding="utf-8")
    used = re.search(r"^ +ref: v(\S+)", workflow, re.MULTILINE)
    assert newest and newest[1] == __version__, "CHANGELOG.md has another version"
    assert used and used[1] == __version__, "examples/github-actions.yml has another version"
