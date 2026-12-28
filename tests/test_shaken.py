"""Every rule against its own templates, with one value at a time replaced.

A template of a user can have a parameter, a condition or a mistake in any place. The tool in
tools/shake.py does the same for all rules together and with more kinds of values.
"""

from pathlib import Path

import pytest

from cfn_review.engine import find_rules
from cfn_review.model import Rule
from tools.shake import look

FOLDER = Path(__file__).parent / "rules"
STILL_TRUE = {
    ("COST-005", "ToFirewall.RouteTableId"),
    ("OPS-003", "NotStarted.DesiredCount"),
    ("OPS-005", "Named.AlarmName"),
    ("REL-002", "Server.SubnetId"),
    ("REL-010", "NotStarted.DesiredCount"),
    ("REL-013", "FromClicks.FunctionName"),
    ("REL-025", "Named.Name"),
    ("SEC-007", "FilesPolicy.Bucket"),
    ("SEC-007", "RestrictedPolicy.Bucket"),
}
"""Read one by one: here the finding is right, or a template like that makes no sense."""


@pytest.mark.parametrize("rule", find_rules(), ids=lambda rule: rule.id)
def test_a_value_that_is_not_known_makes_no_rule_crash_or_sure(rule: Rule) -> None:
    for path in sorted((FOLDER / rule.id).glob("*.yaml")):
        _, _, lines = look(path, [rule], ("maybe", "unknown", "map"))
        bad = [
            line
            for line in lines
            if line[0] in ("maybe", "unknown", "map")  # a crash
            or (line[0] == "surer maybe" and (rule.id, line[1]) not in STILL_TRUE)
        ]
        assert bad == [], path.name
