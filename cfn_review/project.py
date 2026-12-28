"""A folder as one project: which templates are in it, and what a person should know first.

The folder decides what belongs together. Nothing is guessed: whatever looks odd is said.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from cfn_review.join import GivenStack
from cfn_review.model import Architecture, StackNote
from cfn_review.report.shared import for_terminal, printable
from cfn_review.scenarios import ScenarioError
from cfn_review.stack_list import from_arguments, from_file
from cfn_review.template import Template, TemplateError, load, read_file
from cfn_review.terminal import paint, width

STACKS_FILE = "stacks.yaml"
SUFFIXES = (".yaml", ".yml", ".json", ".template")
OTHER_FOLDERS = ("node_modules", "venv", "__pycache__")
"""Folders of other tools, next to those that start with a dot."""
IS_TEMPLATE = re.compile(r'^(AWSTemplateFormatVersion|Resources)["\']?\s*:|"Resources"\s*:', re.M)
MAX_FILES = 2000
MAX_SHOWN = 30
USUAL_WIDTH = 80


@dataclass
class Project:
    name: str
    given: list[GivenStack]
    stacks_file: str = ""
    """The file that says which stacks there are, if the folder has one."""
    broken: list[str] = field(default_factory=list)
    others: list[str] = field(default_factory=list)
    """Files that could be templates by their name, and aren't."""


def open_project(folder: Path) -> Project:
    name = printable(folder.resolve().name) or "project"
    listed = folder / STACKS_FILE
    if listed.is_file() and not IS_TEMPLATE.search(read_file(listed)):
        try:
            return Project(name, from_file(listed), listed.as_posix())
        except TemplateError as error:
            raise TemplateError(f"{STACKS_FILE}: {error}") from None
    project, files = Project(name, []), dict[str, Template]()
    files_found, closed = _files(folder)
    for place in closed:
        shown = place.relative_to(folder).as_posix()
        project.broken.append(f"{shown} may not be opened, so what is in it is left out")
    for path in files_found:
        shown = path.relative_to(folder).as_posix()
        try:
            if not IS_TEMPLATE.search(read_file(path)):
                project.others.append(shown)
                continue
            files[path.as_posix()] = load(path)
        except TemplateError as error:
            project.broken.append(f"{shown} can't be read, so it is left out: {error}")
    if not files:
        raise TemplateError(_nothing_found(project))
    project.given = from_arguments(list(files), files)
    return project


def _files(folder: Path) -> tuple[list[Path], list[Path]]:
    """What may be a template, and the places that this user may not open."""
    found: list[Path] = []
    closed: list[Path] = []

    def refused(error: OSError) -> None:
        closed.append(Path(error.filename))

    for place, inside, names in folder.walk(on_error=refused):
        # What is taken out here is never opened. `node_modules` alone can have 100,000 files.
        inside[:] = [n for n in inside if not n.startswith(".") and n not in OTHER_FOLDERS]
        paths = [place / n for n in names if not n.startswith(".") and n.endswith(SUFFIXES)]
        try:
            found += [path for path in paths if path.is_file()]
        except PermissionError:  # the names may be read, but not the files
            closed.append(place)
        if len(found) > MAX_FILES:
            raise TemplateError(f"more than {MAX_FILES} files: choose the folder of one project")
    return sorted(found), sorted(closed)


def _nothing_found(project: Project) -> str:
    if project.broken:
        return "no template in this folder can be read. " + "; ".join(project.broken[:3])
    return (
        "no CloudFormation template in this folder. A template is a .yaml, .yml, .json or "
        ".template file with a Resources section"
    )


def explain_clash(error: TemplateError, project: Project) -> ScenarioError:
    """Why the templates of a folder can't be one project, and what to do."""
    named = set(re.findall(r"[\w-]+", str(error)))
    files = ", ".join(stack.file for stack in project.given if stack.label in named)
    where = f" (see {files})" if files else ""
    return ScenarioError(
        f"these templates can't be one project: {error}{where}. If they are two versions of "
        f"the same stack, or two projects, give each its own folder. Or write a "
        f"{STACKS_FILE} file that lists the stacks you really deploy"
    )


def describe(project: Project, architecture: Architecture) -> str:
    """What will be reviewed, before it is."""
    count = len({stack.file for stack in project.given})
    templates = "1 template" if count == 1 else f"{count} templates, reviewed together"
    lines = [f"{paint(for_terminal(project.name), 'title')}  {templates}"]
    lines += _files_shown(_tree(project, architecture))
    if project.stacks_file:
        lines.append(f"  The stacks come from {printable(project.stacks_file)}")
    if project.others:
        lines.append(f"  Left out, because they aren't templates: {len(project.others)} files")
    if len(architecture.stacks) > 1 and len(connected(architecture.stacks)[0]) == 1:
        lines.append(paint("  The tool sees no links between them", "soft"))
    notes = [*project.broken, *architecture.notes, *_apart(architecture)]
    if notes:
        lines += [
            "",
            f"{paint('Warnings', 'medium')} (the review still works, but it may miss something)",
        ]
        lines += _short([f"  - {printable(note)}" for note in notes])
    return "\n".join(lines) + "\n"


def _files_shown(lines: list[str]) -> list[str]:
    """In one line when they fit and none is inside another."""
    one = "  " + ", ".join(line.strip() for line in lines)
    nested = any("(nested stack" in line for line in lines)
    return _short(lines) if nested or len(one) > (width() or USUAL_WIDTH) else [one]


def _tree(project: Project, architecture: Architecture) -> list[str]:
    """Nested stacks stand under their parent."""
    if not architecture.stacks:
        return [f"  {for_terminal(stack.file)}" for stack in project.given]
    inside: dict[str, list[StackNote]] = {}
    for stack in architecture.stacks:
        inside.setdefault(stack.parent, []).append(stack)
    lines = []
    todo = [(stack, 1) for stack in reversed(inside.get("", []))]
    while todo:
        stack, depth = todo.pop()
        name = f"  (nested stack {stack.name.rpartition('/')[2]})" if stack.parent else ""
        lines.append(f"{'  ' * depth}{for_terminal(stack.file)}{name}")
        todo += [(child, depth + 1) for child in reversed(inside.get(stack.name, []))]
    return lines


def _apart(architecture: Architecture) -> list[str]:
    """Templates that have nothing to do with the others are maybe another project."""
    groups = connected(architecture.stacks)
    if len(groups) < 2 or len(groups[0]) == 1:  # with no connection at all, none is the odd one
        return []
    files = {stack.name: stack.file for stack in architecture.stacks}
    alone = [files[group[0]] for group in groups[1:]]
    few = ", ".join(alone[:5]) + (f" and {len(alone) - 5} more" if len(alone) > 5 else "")
    verb = "isn't" if len(alone) == 1 else "aren't"
    return [
        f"{few} {verb} connected to {files[groups[0][0]]} in a way that the tool can see. If you "
        "deploy them for the same project, that's fine. If not, give each project its own folder"
    ]


def connected(stacks: Sequence[StackNote]) -> list[list[str]]:
    """The stacks in groups that use each other, the largest group first."""
    group = {stack.name: [stack.name] for stack in stacks}
    for stack in stacks:
        for other in (stack.parent, *stack.needs):
            if other in group and group[other] is not group[stack.name]:
                first, second = group[other], group[stack.name]
                first += second
                for name in second:
                    group[name] = first
    found: list[list[str]] = []
    for members in group.values():
        if not any(members is known for known in found):
            found.append(members)
    return sorted(found, key=len, reverse=True)


def _short(lines: list[str]) -> list[str]:
    if len(lines) <= MAX_SHOWN:
        return lines
    return [*lines[:MAX_SHOWN], f"  ... and {len(lines) - MAX_SHOWN} more"]
