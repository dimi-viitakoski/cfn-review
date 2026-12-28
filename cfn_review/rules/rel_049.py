"""REL-049: a nested stack and its parent that don't fit together.

Only when both templates are given. cfn-lint sees a part of this, and only for a `TemplateURL` that
is a file on the same computer. What doesn't fit is found while the stacks are joined.
"""

from collections.abc import Iterator

from cfn_review.model import (
    Architecture,
    CouldNotCheck,
    Evidence,
    Misfit,
    Pillar,
    Problem,
    Rule,
    Severity,
    Unknown,
    all_of,
)


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    files = {stack.name: stack.file for stack in architecture.stacks}
    places: dict[tuple[str, tuple[str | int, ...]], list[Misfit]] = {}
    for misfit in architecture.misfits:
        places.setdefault((misfit.stack, misfit.path), []).append(misfit)
    for (name, path), found in places.items():
        stack = architecture.resources[name]
        line = stack.line_of(*path)
        answers = [all_of([stack.exists, misfit.answer]) for misfit in found]
        steps = tuple(
            Evidence(misfit.text, line)
            for misfit, answer in zip(found, answers, strict=True)
            if answer is True
        )
        if not steps:
            if isinstance(answers[0], Unknown):
                yield CouldNotCheck(stack, path, answers[0])
        elif found[0].maybe_another_file:
            hint = (
                f"only the file name of {files[name]} is the same, so maybe it's another template"
            )
            yield Problem(stack, path, (*steps, Evidence(hint, line)), Severity.MEDIUM)
        else:
            yield Problem(stack, path, steps)


RULE = Rule(
    id="REL-049",
    title="Nested stack that doesn't fit its parent",
    pillar=Pillar.RELIABILITY,
    severity=Severity.HIGH,
    why="The two templates are written apart, and CloudFormation compares them only during the "
    "deployment. Then the nested stack fails, and everything that was already made is rolled back.",
    fix="Use the same names on both sides. The parent must give the Parameters that the "
    "nested template asks for, and read only Outputs that it has. If the parent is "
    "right, change the nested template, and upload it again before you deploy.",
    example="""
TemplateURL: https://example.s3.amazonaws.com/nested/network.yaml
Parameters:
  Size: small
""",
    docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudformation-stack.html",
    check=check,
)
