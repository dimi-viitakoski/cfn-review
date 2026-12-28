"""Command line: arguments and exit codes."""

import argparse
import sys
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

from cfn_review import __version__
from cfn_review.engine import review, rules_for
from cfn_review.join import NESTED, TEMPLATE_MISSING, GivenStack, join
from cfn_review.limits import DEFAULT_SECONDS, MOST_SECONDS, TooSlow, time_limit
from cfn_review.merge import merge
from cfn_review.model import Architecture, Severity
from cfn_review.policy import (
    DEFAULT_PROFILE,
    EXCEPTIONS_FILE,
    PROFILES,
    Adjustment,
    apply_policy,
    load_exceptions,
    reaches,
)
from cfn_review.project import Project, describe, explain_clash, open_project
from cfn_review.report import coverage, html, json, markdown, sarif, summary
from cfn_review.report.rule import explain
from cfn_review.resolve import resolve
from cfn_review.scenarios import ScenarioError, build_scenarios, parse_overrides, parse_scenarios
from cfn_review.since import compare
from cfn_review.stack_list import from_arguments, from_file, is_named, with_values
from cfn_review.template import TemplateError, load
from cfn_review.terminal import paint

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

FORMATS = {
    "markdown": markdown.render,
    "html": html.render,
    "summary": summary.render,
    "json": json.render,
    "sarif": sarif.render,
}
COVERAGE = {"markdown": coverage.markdown, "json": coverage.as_json}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        """Only what is wrong. The whole list of options would push it out of sight."""
        self.exit(_fail(f"{message.rstrip('.')}. All options: --help"))


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="review",
        description="Review CloudFormation templates for design problems. "
        "Works offline and never changes the template.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "templates",
        nargs="*",
        metavar="[NAME=]TEMPLATE",
        help="the folder of a project, or a YAML or JSON template. Several templates are reviewed "
        "together, as stacks in one region. NAME is the name of the stack, which is often part of "
        "the names of its exports",
    )
    parser.add_argument(
        "--time-limit",
        type=int,
        default=DEFAULT_SECONDS,
        metavar="SECONDS",
        help="stop a review that takes longer than this, 0 for no limit (default: %(default)s)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="only show which templates belong to the project and what looks odd; needs a folder",
    )
    parser.add_argument(
        "--explain",
        metavar="RULE",
        help="show what a rule means and how to fix it, for example SEC-001; needs no template",
    )
    parser.add_argument(
        "--stacks",
        type=Path,
        metavar="FILE",
        help="a file that lists the stacks, their parameters and their connections; "
        "use it instead of templates",
    )
    parser.add_argument(
        "--coverage",
        action="store_true",
        help="show which services and resource types the rules cover; needs no template. "
        "Programs can add --format json",
    )
    parser.add_argument(
        "--param",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="use this value for a parameter instead of its default; can be repeated",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        default=[],
        metavar="NAME:KEY=VALUE",
        help="like --param, but only for the scenario with this name, such as prod:Env=prod. "
        "Every scenario is reviewed, and one report shows all results",
    )
    parser.add_argument(
        "--profile",
        choices=list(PROFILES),
        default=DEFAULT_PROFILE,
        help="what the stack is for (default: %(default)s)",
    )
    parser.add_argument(
        "--exceptions",
        type=Path,
        metavar="FILE",
        help="a file with findings that you accept "
        f"(default: {EXCEPTIONS_FILE} in the current folder, if there is one)",
    )
    parser.add_argument(
        "--format",
        choices=list(FORMATS),
        default="markdown",
        help="how the report is written (default: %(default)s)",
    )
    parser.add_argument(
        "--since",
        type=Path,
        metavar="FILE",
        help="the JSON report of an earlier review; the new report says what changed since then",
    )
    parser.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        default=Severity.HIGH.value,
        help="exit with 1 for a finding at this severity or worse (default: %(default)s)",
    )
    parser.add_argument("--version", action="version", version=f"cfn-review {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    if not 0 <= arguments.time_limit <= MOST_SECONDS:
        parser.error(f"--time-limit must be from 0 to {MOST_SECONDS}, which is one day")
    try:
        with time_limit(arguments.time_limit):
            return _run(parser, arguments)
    except TooSlow:
        return _fail(
            f"stopped after {arguments.time_limit} seconds. Review fewer templates at once, or "
            "allow more with --time-limit"
        )


def _run(parser: argparse.ArgumentParser, arguments: argparse.Namespace) -> int:
    if arguments.coverage:
        if arguments.templates or arguments.stacks or arguments.format not in COVERAGE:
            parser.error(
                "--coverage takes no template, and its --format can only be markdown or json"
            )
        print(COVERAGE[arguments.format](rules_for(arguments.profile)), end="")
        return EXIT_CLEAN
    if arguments.explain:
        return _explain(arguments.explain)
    if bool(arguments.templates) == bool(arguments.stacks):
        parser.error("give a folder or templates, or use one of --stacks, --coverage and --explain")
    folders = [name for name in arguments.templates if Path(name).is_dir()]
    if folders and len(arguments.templates) > 1:
        parser.error("give one folder at a time, because each folder is one project")
    if arguments.check and not folders:
        parser.error("--check needs a folder")
    try:
        project = open_project(Path(folders[0])) if folders else None
        title, path, architectures = _read(arguments, project)
    except TemplateError as error:
        place = arguments.stacks or ", ".join(arguments.templates)
        if folders:
            place = Path(folders[0]).resolve().name or folders[0]
        return _fail(f"{place}: {error}")
    except ScenarioError as error:
        return _fail(str(error))
    if project:
        plan = describe(project, architectures[0])
        print(plan, end="", file=sys.stdout if arguments.check else sys.stderr)
        if arguments.check:
            return EXIT_CLEAN
    exceptions_file = arguments.exceptions or _exceptions_in(folders)
    try:
        exceptions: list[Adjustment] = []
        if arguments.exceptions or exceptions_file.exists():
            exceptions = load_exceptions(exceptions_file)
    except TemplateError as error:
        return _fail(f"{exceptions_file}: {error}")
    rules = rules_for(arguments.profile)
    found = merge([review(title, one, rules, go_on=True) for one in architectures])
    found = replace(found, path=path)
    result = apply_policy(found, exceptions, arguments.profile)
    if arguments.since:
        try:
            result = replace(result, since=compare(result, arguments.since))
        except TemplateError as error:
            return _fail(f"{arguments.since}: {error}")
    print(FORMATS[arguments.format](result), end="")
    serious = reaches(result, Severity(arguments.fail_on))
    return EXIT_FINDINGS if serious or result.crashes else EXIT_CLEAN


def _read(
    arguments: argparse.Namespace, project: Project | None
) -> tuple[str, str, list[Architecture]]:
    """The title of the report, the file if there is only one, and what the templates build."""
    shared, named = parse_overrides(arguments.param), parse_scenarios(arguments.scenario)
    templates = arguments.templates
    if project and (len(project.given) > 1 or project.stacks_file):
        try:
            return project.name, "", join_all(project.given, shared, named)
        except TemplateError as error:
            raise explain_clash(error, project) from None
    if not project and (arguments.stacks or len(templates) > 1 or is_named(templates[0])):
        given = _stacks(arguments)
        return ", ".join(stack.label for stack in given), "", join_all(given, shared, named)
    path = Path(project.given[0].file if project else templates[0])
    template = project.given[0].template if project else load(path)
    scenarios = build_scenarios(template, shared, named)
    found = [_with_missing_stacks(resolve(template, scenario)) for scenario in scenarios]
    return path.name, path.as_posix(), found


def _with_missing_stacks(architecture: Architecture) -> Architecture:
    """`join` says this when there are several templates. One alone has nested stacks as well."""
    nested = architecture.of_type(*NESTED)
    return replace(architecture, notes=[TEMPLATE_MISSING.format(s.logical_id) for s in nested])


def _explain(name: str) -> int:
    rules = {rule.id: rule for profile in PROFILES for rule in rules_for(profile)}
    if name.upper() not in rules:
        return _fail(f"there is no rule {name!r}. Rules have names like SEC-001")
    print(explain(rules[name.upper()]), end="")
    return EXIT_CLEAN


def _exceptions_in(folders: Sequence[str]) -> Path:
    """Those of the project come first, and then those of the current folder."""
    for folder in folders:
        if (own := Path(folder) / EXCEPTIONS_FILE).exists():
            return own
    return Path(EXCEPTIONS_FILE)


def _stacks(arguments: argparse.Namespace) -> list[GivenStack]:
    if arguments.stacks:
        return from_file(arguments.stacks)
    return from_arguments(arguments.templates)


def join_all(
    given: Sequence[GivenStack], shared: Mapping[str, str], named: Mapping[str, Mapping[str, str]]
) -> list[Architecture]:
    """The stacks together, once for each scenario."""
    if not named:
        return [join(with_values(given, shared))]
    return [join(with_values(given, {**shared, **own}), name) for name, own in named.items()]


def _fail(message: str) -> int:
    # Messages can quote the template, which must not control the terminal.
    safe = "".join(c if c.isprintable() else "?" for c in message[:900])
    print(f"{paint('error:', 'critical')} {safe}", file=sys.stderr)
    return EXIT_ERROR
