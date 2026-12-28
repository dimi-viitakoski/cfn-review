"""One rule, explained without a template."""

from cfn_review.model import Rule
from cfn_review.report.shared import MEANING
from cfn_review.terminal import heading, paint, wrapped


def explain(rule: Rule) -> str:
    example = "\n".join(f"  {line}".rstrip() for line in rule.example.strip("\n").splitlines())
    severity = rule.severity.value
    return "\n\n".join(
        [
            f"{paint(f'{rule.id} {rule.title}', 'title')}\n"
            f"{rule.pillar.value}, usually {paint(severity, severity)}: {MEANING[rule.severity]}",
            f"{heading('Why it matters')}\n{wrapped(rule.why)}",
            f"{heading('Fix')}\n{wrapped(rule.fix)}",
            f"{heading('Example')}\n{example}",
            f"{heading('Read more')}\n{rule.docs}\n",
        ]
    )
