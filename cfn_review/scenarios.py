"""Where parameter values come from. A scenario is one set of values, such as those for `prod`."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from cfn_review.template import Parameter, Template

SCENARIO_NAME = re.compile(r"[A-Za-z0-9_-]{1,40}")
SECRET_NAME = re.compile(r"pass|pwd|secret|token|key|credential", re.IGNORECASE)


class ScenarioError(Exception):
    """The parameter values don't fit the template. Never contains a value."""


@dataclass(frozen=True)
class Scenario:
    values: Mapping[str, str]
    """Parameters without a value are left out: they are unknown, not empty."""
    changed: tuple[str, ...] = ()
    name: str = ""


def build_scenarios(
    template: Template, shared: Mapping[str, str], named: Mapping[str, Mapping[str, str]]
) -> list[Scenario]:
    """One for each name, where its own values win from the shared ones. Without names, just one."""
    if not named:
        return [build_scenario(template, shared)]
    scenarios = []
    for name, own in named.items():
        try:
            scenarios.append(replace(build_scenario(template, {**shared, **own}), name=name))
        except ScenarioError as error:
            raise ScenarioError(f"scenario {name!r}: {error}") from None
    return scenarios


def build_scenario(template: Template, overrides: Mapping[str, str] | None = None) -> Scenario:
    """The template's defaults, with some of them replaced."""
    overrides = overrides or {}
    for name, value in overrides.items():
        _check(template.parameters.get(name), name, value)
    defaults = {p.name: p.default for p in template.parameters.values() if p.default is not None}
    return Scenario({**defaults, **overrides}, tuple(sorted(overrides)))


def parse_overrides(arguments: Sequence[str]) -> dict[str, str]:
    """`Key=Value` texts from the command line. A value may contain more `=` signs."""
    overrides: dict[str, str] = {}
    for argument in arguments:
        _add(overrides, argument, "--param", "Key=Value")
    return overrides


def parse_scenarios(arguments: Sequence[str]) -> dict[str, dict[str, str]]:
    """`Name:Key=Value` texts, or only `Name` for a scenario without values of its own."""
    scenarios: dict[str, dict[str, str]] = {}
    for argument in arguments:
        name, separator, setting = argument.partition(":")
        if not SCENARIO_NAME.fullmatch(name):
            raise ScenarioError(
                "--scenario needs the form Name:Key=Value. "
                "A name has only letters, digits, - and _, and at most 40 of them"
            )
        values = scenarios.setdefault(name, {})
        if separator:
            _add(values, setting, f"--scenario {name}", "Name:Key=Value")
    return scenarios


def _add(values: dict[str, str], setting: str, option: str, form: str) -> None:
    key, separator, value = setting.partition("=")
    if not key or not separator:
        raise ScenarioError(f"{option} needs the form {form}")
    if key in values:
        raise ScenarioError(f"{option}: {key!r} is given twice")
    values[key] = value


def _check(parameter: Parameter | None, name: str, value: str) -> None:
    if parameter is None:
        raise ScenarioError(f"the template has no parameter {name!r}")
    values = [v.strip() for v in value.split(",")] if is_list(parameter) else [value]
    if parameter.allowed_values and not set(values) <= set(parameter.allowed_values):
        raise ScenarioError(f"the value for {name!r} is not one of its AllowedValues")


def may_be_secret(parameter: Parameter) -> bool:
    return parameter.no_echo or bool(SECRET_NAME.search(parameter.name.rpartition("/")[2]))


def is_list(parameter: Parameter) -> bool:
    return parameter.type == "CommaDelimitedList" or parameter.type.startswith("List<")
