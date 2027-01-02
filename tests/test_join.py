"""Several stacks reviewed together."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from cfn_review.cli import main
from cfn_review.engine import review, rules_for
from cfn_review.join import GivenStack, join
from cfn_review.model import Architecture, AttributeRef, ResourceRef, Unknown, file_of
from cfn_review.resolve import resolve
from cfn_review.scenarios import ScenarioError, build_scenario
from cfn_review.stack_list import from_file, with_values
from cfn_review.template import TemplateError, load, parse

ROOT = Path(__file__).parent.parent
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from cut import cut  # noqa: E402
from test_stacks import EVENTS, WEB, edited  # noqa: E402

EXAMPLE = ROOT / "examples" / "stacks"
VPC = "Resources: {Vpc: {Type: 'AWS::EC2::VPC'}, Other: {Type: 'AWS::EC2::VPC'}}\n"
USER = "Resources:\n  Thing: {{Type: 'Custom::Thing', Properties: {{Value: {}}}}}\n"

NOT_YET = "the tool can't work out Fn::GetStackOutput"


def stack(label: str, text: str, **more: Any) -> GivenStack:
    return GivenStack(label, parse(text), more.pop("file", f"{label}.yaml"), label, **more)


def exporting(value: str, name: str = "x", more: str = "") -> str:
    return VPC + f"Outputs: {{Id: {{Value: {value}, Export: {{Name: {name}}}{more}}}}}\n"


def value(architecture: Architecture, name: str = "app/Thing") -> Any:
    return architecture.resources[name].get("Value")


# --- exports ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("!Ref Vpc", ResourceRef("net/Vpc")),
        ("!GetAtt Vpc.CidrBlock", AttributeRef("net/Vpc", "CidrBlock")),
        ("!Sub '${Vpc}'", ResourceRef("net/Vpc")),
        ("plain", "plain"),
    ],
)
def test_an_import_is_what_the_other_stack_exports(output: str, expected: Any) -> None:
    app = USER.format("!ImportValue x")
    assert value(join([stack("app", app), stack("net", exporting(output))])) == expected


def test_a_list_goes_through_an_export() -> None:
    app = USER.format("!Split [',', !ImportValue x]")
    net = exporting("!Join [',', [!Ref Vpc, !GetAtt Other.VpcId, plain]]")
    result = value(join([stack("net", net), stack("app", app)]))
    assert list(result) == [ResourceRef("net/Vpc"), AttributeRef("net/Other", "VpcId"), "plain"]


def test_an_export_can_contain_the_name_of_its_stack() -> None:
    net = exporting("!Ref Vpc", "!Sub '${AWS::StackName}-Vpc'")
    app = USER.format("!ImportValue net-Vpc")
    assert value(join([stack("net", net), stack("app", app)])) == ResourceRef("net/Vpc")
    unnamed = GivenStack("one", parse(net), "one.yaml")
    joined = join([unnamed, stack("app", app)])
    assert isinstance(value(joined), Unknown)
    [note] = joined.notes
    assert note.endswith("It would fit if the stack of one is called 'net'")


@pytest.mark.parametrize(
    ("net", "reason"),
    [
        (exporting("!Ref Vpc", "y"), "no given stack exports this value"),
        (exporting("!GetStackOutput {StackName: a, OutputName: b}"), NOT_YET),
        (exporting("!Ref Gone"), "'Gone' is not in the template"),
        (exporting("!ImportValue y"), "no given stack exports this value"),
    ],
)
def test_what_is_not_handed_over_stays_unknown(net: str, reason: str) -> None:
    result = value(join([stack("net", net), stack("app", USER.format("!ImportValue x"))]))
    assert isinstance(result, Unknown)
    assert result.reason == reason


def test_stacks_that_need_each_other_for_a_value_leave_it_unknown() -> None:
    one = exporting("!ImportValue y", "x")
    two = exporting("!ImportValue x", "y")
    app = USER.format("!ImportValue x")
    result = value(join([stack("one", one), stack("two", two), stack("app", app)]))
    assert result == Unknown("the stacks need each other for this value")


def test_one_stack_with_the_same_export_twice_is_refused() -> None:
    net = VPC + "Outputs: {A: {Value: a, Export: {Name: x}}, B: {Value: b, Export: {Name: x}}}"
    with pytest.raises(TemplateError, match="net exports 'x' twice, which AWS refuses"):
        join([stack("net", net), stack("app", USER.format("!ImportValue x"))])


def test_the_same_export_twice_is_refused() -> None:
    with pytest.raises(TemplateError, match="one and two both export 'x'"):
        join(
            [
                stack("one", exporting("!Ref Vpc")),
                stack("two", exporting("!Ref Vpc")),
                stack("app", USER.format("!ImportValue x")),
            ]
        )


def test_an_output_that_a_condition_leaves_out_exports_nothing() -> None:
    net = "Conditions: {Never: !Equals [a, b]}\n" + exporting("!Ref Vpc", more=", Condition: Never")
    joined = join([stack("net", net), stack("app", USER.format("!ImportValue x"))])
    assert joined.notes == ["app imports 'x', which no given stack exports"]


@pytest.mark.parametrize("name", ["${AWS::Region}-x", "a-${AWS::AccountId}", "${AWS::Partition}"])
def test_a_name_with_the_region_or_account_is_the_same_in_all_stacks(name: str) -> None:
    net = exporting("!Ref Vpc", f"!Sub '{name}'")
    joined = join(
        [stack("app", USER.format(f"!ImportValue {{'Fn::Sub': '{name}'}}")), stack("net", net)]
    )
    assert value(joined) == ResourceRef("net/Vpc")
    assert joined.notes == []


@pytest.mark.parametrize("name", ["${AWS::StackId}-x", "${AWS::Region}-y"])
def test_another_name_that_is_not_known_fits_nothing(name: str) -> None:
    net = exporting("!Ref Vpc", f"!Sub '{name.replace('y', 'x')}'")
    joined = join(
        [stack("app", USER.format(f"!ImportValue {{'Fn::Sub': '{name}'}}")), stack("net", net)]
    )
    assert isinstance(value(joined), Unknown)
    assert "app imports a value whose name is not known" in joined.notes[0]


def test_nested_stacks_that_get_the_same_open_parameter_have_the_same_names() -> None:
    parent = """\
Parameters: {Project: {Type: String}, Other: {Type: String}}
Resources:
  Net:
    Type: AWS::CloudFormation::Stack
    Properties: {TemplateURL: ./net.yaml, Parameters: {Name: !Ref Project}}
  App:
    Type: AWS::CloudFormation::Stack
    Properties: {TemplateURL: ./app.yaml, Parameters: {Name: !Ref GIVEN}}
"""
    named = "Parameters: {Name: {Type: String}}\n"
    parts = [
        stack("net", named + exporting("!Ref Vpc", "!Sub '${Name}-x'")),
        stack("app", named + USER.format("!ImportValue {'Fn::Sub': '${Name}-x'}")),
    ]
    same = join([stack("top", parent.replace("GIVEN", "Project")), *parts])
    assert value(same, "top/App/Thing") == ResourceRef("top/Net/Vpc")
    other = join([stack("top", parent.replace("GIVEN", "Other")), *parts])
    assert isinstance(value(other, "top/App/Thing"), Unknown)


@pytest.mark.parametrize(
    ("labels", "who"),
    [("ab", "a and b import"), ("abc", "a, b and c import"), ("abcde", "a, b and 3 more import")],
)
def test_an_export_that_several_stacks_miss_is_one_note(labels: str, who: str) -> None:
    users = [stack(label, USER.format("!ImportValue x")) for label in labels]
    assert join(users).notes == [f"{who} 'x', which no given stack exports"]


# --- nested stacks ------------------------------------------------------------------------

PARENT = """\
Parameters: {Make: {Type: String, Default: "yes"}}
Conditions: {Made: !Equals [!Ref Make, "yes"]}
Resources:
  Net:
    Type: AWS::CloudFormation::Stack
    Condition: Made
    Properties: {TemplateURL: !Sub "https://${AWS::Region}.example/child/net.yaml?v=1"}
  App:
    Type: AWS::CloudFormation::Stack
    Properties:
      TemplateURL: ./app.yaml
      Parameters:
        Places: !Join [",", [!GetAtt Net.Outputs.Id, !Ref Own]]
  Own: {Type: AWS::EC2::VPC}
"""
CHILD = (
    "Parameters: {Places: {Type: CommaDelimitedList}, Kept: {Type: String, Default: here}}\n"
    "Resources:\n"
    "  Thing: {Type: 'Custom::Thing', Properties: {Value: !Ref Places, Kept: !Ref Kept}}\n"
)


def nested(parent: str = PARENT, **more: Any) -> Architecture:
    net = VPC + "Outputs: {Id: {Value: !Ref Vpc}}\n"
    return join(
        [
            stack("app", CHILD, file="child/app.yaml"),
            stack("net", net, file="child/net.yaml"),
            stack("main", parent, **more),
        ]
    )


def test_values_go_into_a_nested_stack_and_come_back() -> None:
    joined = nested()
    assert [(s.name, s.parent) for s in joined.stacks] == [
        ("main", ""),
        ("main/Net", "main"),
        ("main/App", "main"),
    ]
    places = value(joined, "main/App/Thing")
    assert list(places) == [ResourceRef("main/Net/Vpc"), ResourceRef("main/Own")]
    assert joined.resources["main/App/Thing"].get("Kept") == "here"


def test_a_nested_stack_that_is_not_made_has_no_resources() -> None:
    joined = nested(values={"Make": "no"})
    assert "main/Net/Vpc" not in joined.resources
    assert isinstance(value(joined, "main/App/Thing"), Unknown)


def test_a_nested_stack_that_may_be_made_has_resources_that_may_exist() -> None:
    joined = nested(PARENT.replace(', Default: "yes"', ""))
    assert isinstance(joined.resources["main/Net/Vpc"].exists, Unknown)
    assert joined.resources["main/Own"].exists is True


def test_the_same_template_can_be_used_twice() -> None:
    parent = PARENT.replace("./app.yaml", "net.yaml")
    joined = nested(parent)
    assert {"main/Net/Vpc", "main/App/Vpc"} <= joined.resources.keys()


def test_a_nested_template_that_was_not_given_is_named() -> None:
    joined = join([stack("main", PARENT)])
    assert joined.notes == [
        "main/Net is a nested stack whose template was not given",
        "main/App is a nested stack whose template was not given",
    ]


def test_a_missing_template_of_a_stack_that_is_not_made_is_no_gap() -> None:
    joined = join([stack("main", PARENT, values={"Make": "no"})])
    assert joined.notes == ["main/App is a nested stack whose template was not given"]


def test_a_template_inside_itself_does_not_run_forever() -> None:
    inside = (
        "Resources: {S: {Type: 'AWS::CloudFormation::Stack', Properties: {TemplateURL: a.yaml}}}"
    )
    main_ = inside.replace("{S:", "{M:")
    joined = join([stack("a", inside), stack("main", main_)])
    assert joined.notes == ["main/M/S contains itself, so it was not opened"]
    with pytest.raises(TemplateError, match="contain each other"):
        join([stack("a", inside)])


def test_a_small_input_can_not_make_endless_stacks() -> None:
    def layer(below: str) -> str:
        body = f"{{Type: 'AWS::CloudFormation::Stack', Properties: {{TemplateURL: {below}.yaml}}}}"
        return "Resources: {" + ", ".join(f"S{n}: {body}" for n in range(9)) + "}"

    stacks = [stack(f"s{n}", layer(f"s{n + 1}")) for n in range(5)]
    with pytest.raises(TemplateError, match="more than 500 stacks"):
        join(stacks)


def test_a_nested_stack_is_made_after_what_its_parent_gives_it() -> None:
    joined = nested()
    assert "main/Own" in joined.resources["main/App/Thing"].waits_for
    assert "main/Net/Vpc" in joined.resources["main/Net"].waits_for


# --- by hand, and the file ----------------------------------------------------------------

LIST_USER = "Parameters: {P: {Type: List<AWS::EC2::VPC::Id>}}\n" + USER.format("!Ref P")


@pytest.mark.parametrize(
    ("sources", "expected"),
    [
        (["net.Id"], [ResourceRef("net/Vpc")]),
        (["net.Other"], [ResourceRef("net/Other")]),
        (["net.Id", "net.Other.Arn"], [ResourceRef("net/Vpc"), AttributeRef("net/Other", "Arn")]),
    ],
)
def test_a_connection_by_hand(sources: list[str], expected: list[Any]) -> None:
    app = stack("app", LIST_USER, connections={"P": sources})
    assert list(value(join([app, stack("net", exporting("!Ref Vpc"))]))) == expected


@pytest.mark.parametrize(
    ("connections", "message"),
    [
        ({"Q": ["net.Id"]}, "app has no parameter 'Q'"),
        ({"P": ["nat.Id"]}, "there is no stack 'nat'"),
        ({"P": ["net.Idd"]}, "net has no output or resource with that name"),
    ],
)
def test_a_wrong_connection_is_an_error(connections: dict[str, list[str]], message: str) -> None:
    app = stack("app", LIST_USER, connections=connections)
    with pytest.raises(ScenarioError, match=message):
        join([app, stack("net", exporting("!Ref Vpc"))])


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a: 1", "expected 'stacks'"),
        ("stacks: []", "must have a name for each stack"),
        ("stacks: {a_b: {template: x.yaml}}", "can't be the name of a stack"),
        ("stacks: {a: {file: x.yaml}}", "needs a 'template'"),
        ("stacks: {a: {template: x.yaml, params: {}}}", "unknown key 'params'"),
        ("stacks: {a: {template: x.yaml}}\nnested: x.yaml", "must be a list of files"),
        ("stacks: {a: {template: x.yaml, connect: {P: net}}}", "needs the form stack.Output"),
        ("stacks: {a: {template: x.yaml, connect: {P: b.C}, parameters: {P: 1}}}", "'P' is in"),
        ("stacks: {a: {template: gone.yaml}}", "gone.yaml: file not found"),
    ],
)
def test_a_wrong_file_says_what_is_wrong(tmp_path: Path, text: str, message: str) -> None:
    (tmp_path / "x.yaml").write_text(VPC)
    (tmp_path / "stacks.yaml").write_text(text)
    with pytest.raises((TemplateError, ScenarioError), match=message):
        from_file(tmp_path / "stacks.yaml")


def test_a_value_for_all_stacks_goes_where_it_fits() -> None:
    env = "Parameters: {Env: {Type: String}}\n" + VPC
    result = with_values([stack("a", env), stack("b", VPC)], {"Env": "prod"})
    assert [given.values for given in result] == [{"Env": "prod"}, {}]
    with pytest.raises(ScenarioError, match="no template has a parameter 'Size'"):
        with_values(result, {"Size": "1"})


# --- the example, from the command line ---------------------------------------------------


def run(capsys: pytest.CaptureFixture[str], *arguments: str) -> tuple[int, str]:
    code = main(list(arguments))
    return code, capsys.readouterr().out


@pytest.mark.parametrize("name", ["network", "data", "app"])
def test_each_example_stack_looks_ready_alone(
    capsys: pytest.CaptureFixture[str], name: str
) -> None:
    assert run(capsys, str(EXAMPLE / f"{name}.yaml"))[0] == 0


def test_together_they_do_not_work(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(capsys, "--stacks", str(EXAMPLE / "stacks.yaml"), "--format", "json")
    found = json.loads(out)
    high = [f for f in found["findings"] if f["severity"] == "high"]
    assert code == 1
    assert [(f["rule"], f["resource"]) for f in high] == [("REL-040", "shop-network/DataGroup")]
    files = [Path(step["file"]).name for step in high[0]["evidence"]]
    assert files == ["app.yaml", "network.yaml"]
    assert found["missing_connections"] == []
    assert [s["name"] for s in found["stacks"]] == ["shop-network", "shop-data", "shop-app"]


def test_names_on_the_command_line(capsys: pytest.CaptureFixture[str]) -> None:
    files = [f"shop-{n}={EXAMPLE / n}.yaml" for n in ("network", "data", "app")]
    _, out = run(capsys, *files)
    assert "Connections that could not be made" not in out
    _, out = run(capsys, *(file.partition("=")[2] for file in files))
    assert "is called 'shop-network'" in out


def test_an_address_inside_a_text_is_followed_too(tmp_path: Path) -> None:
    for file in EXAMPLE.glob("*.yaml"):
        text = file.read_text().replace(
            "DB_HOST: !Ref DatabaseAddress", 'URL: !Sub "mysql://${DatabaseAddress}/shop"'
        )
        (tmp_path / file.name).write_text(text)
    found = results(join(from_file(tmp_path / "stacks.yaml")))
    assert "REL-040" in {rule for rule, how, *_ in found if how == "high"}


def test_sarif_points_to_the_right_file(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = run(capsys, "--stacks", str(EXAMPLE / "stacks.yaml"), "--format", "sarif")
    [result] = [r for r in json.loads(out)["runs"][0]["results"] if r["ruleId"] == "REL-040"]
    [place] = result["locations"]
    assert place["physicalLocation"]["artifactLocation"]["uri"].endswith("/network.yaml")


def test_several_scenarios_of_several_stacks(capsys: pytest.CaptureFixture[str]) -> None:
    stacks = ("--stacks", str(EXAMPLE / "stacks.yaml"))
    _, out = run(capsys, *stacks, "--scenario", "good", "--scenario", "bad:Network=other")
    assert "only in good" in out
    assert "import 'other-DataSubnets'" in out


@pytest.mark.parametrize(
    "arguments",
    [[], ["--stacks", "x.yaml", "y.yaml"], ["--coverage", "--stacks", "x.yaml"]],
)
def test_templates_or_a_file_but_not_both(arguments: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(arguments)
    assert error.value.code == 2


# --- the same answers as for one template -------------------------------------------------

OTHER_PLACE = {"OPS-001", "COST-001"}
"""Rules that report only the first of several, which can be another one after a cut."""
Results = set[tuple[str, str, str, int]]


def results(architecture: Architecture) -> Results:
    found = review("t", architecture, rules_for("production"))
    items = [(f.rule.id, f.severity.value, f.resource, f.line) for f in found.findings]
    items += [(u.rule.id, "unknown", u.resource, u.line) for u in found.unchecked]
    return {(rule, how, name.rpartition("/")[2], line) for rule, how, name, line in items}


@pytest.mark.parametrize(
    "path",
    sorted((ROOT / "tests" / "rules").glob("*/*.yaml")),
    ids=lambda path: f"{path.parent.name}-{path.stem}",
)
def test_the_name_of_a_stack_changes_nothing(path: Path) -> None:
    template = load(path)
    named = join([GivenStack("user-dlq-secret", template, "t.yaml")])
    assert results(named) == results(resolve(template, build_scenario(template)))
    assert all(file_of(resource.line) == "t.yaml" for resource in named.resources.values())


CHANGES = [("web", name, edits) for name, (edits, _) in WEB.items()]
CHANGES += [("events", name, edits) for name, (edits, _) in EVENTS.items()]


@pytest.mark.parametrize(("name", "change", "edits"), CHANGES, ids=[c[1] for c in CHANGES])
def test_a_network_in_a_stack_of_its_own_gives_the_same(
    name: str, change: str, edits: list[tuple[str, str]]
) -> None:
    template = parse(edited(name, edits))
    whole = results(resolve(template, build_scenario(template)))
    for way in ("nested", "exports"):
        together = results(join(cut(template, way, natural=True)))
        different = {rule for rule, *_ in whole ^ together} - OTHER_PLACE
        if "exported" in change and way == "nested":
            different -= {"REL-002"}  # the parent doesn't read the output, so nobody can
        assert different <= {"REL-011"}  # the cut changes what is made first
        assert not {r for r in together - whole if r[1] in ("critical", "high")}


QUEUE = "Resources: {Jobs: {Type: AWS::SQS::Queue}}\nOutputs: {Arn: {Value: !GetAtt Jobs.Arn}}\n"
READER = """\
Parameters: {QueueArn: {Type: String}}
Resources:
  Worker: {Type: AWS::Lambda::Function, Properties: {Timeout: %s}}
  Reads:
    Type: AWS::Lambda::EventSourceMapping
    Properties: {EventSourceArn: !Ref QueueArn, FunctionName: !Ref Worker}
"""


@pytest.mark.parametrize(("timeout", "how"), [(60, "medium"), (30, "low"), (5, None)])
def test_a_queue_that_is_too_fast_for_a_function_in_another_stack(
    timeout: int, how: str | None
) -> None:
    app = stack("app", READER % timeout, connections={"QueueArn": ["data.Arn"]})
    found = results(join([stack("data", QUEUE), app]))
    assert [how for rule, how, *_ in found if rule == "REL-028"] == ([how] if how else [])


DATABASE = """\
Resources:
  Web: {Type: AWS::EC2::SecurityGroup}
  Data:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 10.0.0.0/8}]
  Base:
    Type: AWS::RDS::DBInstance
    Properties: {Engine: mysql, VPCSecurityGroups: [!Ref Data]}
Outputs:
  Web: {Value: !Ref Web, Export: {Name: web}}
  Host: {Value: !GetAtt Base.Endpoint.Address, Export: {Name: host}}
"""
SERVICE = """\
Resources:
  Task:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: [{Name: app, Environment: [{Name: HOST, Value: !ImportValue host}]}]
  App:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref Task
      NetworkConfiguration:
        AwsvpcConfiguration: {SecurityGroups: [!ImportValue web], Subnets: [subnet-1]}
"""


def test_a_container_that_gets_an_address_from_another_stack() -> None:
    found = results(join([stack("data", DATABASE), stack("app", SERVICE)]))
    assert ("REL-040", "high", "Data") in {(rule, how, name) for rule, how, name, _ in found}


def test_a_macro_may_still_make_a_nested_stack_fit() -> None:
    child = "Parameters: {Size: {Type: String}}\nResources: {A: {Type: 'AWS::SNS::Topic'}}"
    parent = (
        "Resources: {S: {Type: 'AWS::CloudFormation::Stack', Properties: {TemplateURL: c.yaml}}}"
    )
    for transform, count in {
        "": 1,
        "Transform: AWS::Serverless-2016-10-31\n": 1,
        "Transform: [AWS::LanguageExtensions, Own]\n": 0,
        "Transform: {Name: 'AWS::Include', Parameters: {Location: a.yaml}}\n": 0,
    }.items():
        for stacks in ([transform + parent, child], [parent, transform + child]):
            joined = join([stack("main", stacks[0]), stack("c", stacks[1])])
            assert len(joined.misfits) == count, transform


NESTED = "Type: 'AWS::CloudFormation::Stack', Properties: {TemplateURL: %s}"
TOPIC = "Resources: {T: {Type: 'AWS::SNS::Topic'}}\n"
READS = "Resources: {S: {%s}, T: {Type: 'AWS::SNS::Topic', Properties: {DisplayName: %s}}}"


@pytest.mark.parametrize("name", ["Fn::ForEach::Names", "Fn::Transform"])
def test_a_loop_in_the_outputs_may_make_the_one_that_is_read(name: str) -> None:
    main_ = READS % (NESTED % "c.yaml", "!GetAtt S.Outputs.OutA")
    known = TOPIC + "Outputs: {Other: {Value: x}}\n"
    assert len(join([stack("main", main_), stack("c", known)]).misfits) == 1
    looped = TOPIC + f"Outputs: {{'{name}': [N, [A], {{}}]}}\n"
    assert join([stack("main", main_), stack("c", looped)]).misfits == []


def test_an_output_that_only_an_undecided_stack_reads() -> None:
    main_ = """\
Parameters: {More: {Type: String}}
Conditions: {WantsMore: !Equals [!Ref More, 'yes']}
Resources:
  S: {Type: AWS::CloudFormation::Stack, Properties: {TemplateURL: c.yaml}}
  Extra:
    Type: AWS::CloudFormation::Stack
    Condition: WantsMore
    Properties: {TemplateURL: n.yaml, Parameters: {Name: !GetAtt S.Outputs.Gone}}
"""
    extra = (
        "Parameters: {Name: {Type: String}}\n"
        "Resources: {T: {Type: 'AWS::SNS::Topic', Properties: {DisplayName: !Ref Name}}}"
    )
    given = [stack("main", main_), stack("c", TOPIC), stack("n", extra)]
    assert [isinstance(m.answer, Unknown) for m in join(given).misfits] == [True]


def test_allowed_values_that_are_numbers() -> None:
    def fits(value: str) -> bool:
        main_ = f"Resources: {{S: {{{NESTED % f'c.yaml, Parameters: {{V: {value}}}'}}}}}"
        child = "Parameters: {V: {Type: String, AllowedValues: [1.10, '010', small]}}\n" + TOPIC
        return not join([stack("main", main_), stack("c", child)]).misfits

    assert all(map(fits, ["'1.10'", "1.1", "'10'", "small"]))
    assert not any(map(fits, ["'1.2'", "large"]))


def test_a_refused_value_is_not_shown() -> None:
    main_ = f"Resources: {{S: {{{NESTED % 'c.yaml, Parameters: {Size: s3cret}'}}}}}"
    child = "Parameters: {Size: {Type: String, AllowedValues: [small, large]}}\n" + TOPIC
    (misfit,) = join([stack("main", main_), stack("c", child)]).misfits
    assert misfit.text == "c.yaml doesn't allow this value for Size, only small, large"


@pytest.mark.parametrize("secret", ["P: {NoEcho: true, ", "DbPassword: {"])
def test_the_hint_for_a_name_shows_no_secret(secret: str) -> None:
    name = secret.partition(":")[0]
    app = (
        f"Parameters: {{{secret}Type: String, Default: hunter2}}}}\n"
        "Resources: {G: {Type: 'AWS::EC2::SecurityGroup', Properties: "
        f"{{VpcId: !ImportValue {{'Fn::Sub': '${{{name}}}-in'}}}}}}}}\n"
    )
    network = (
        "Resources: {V: {Type: 'AWS::EC2::VPC'}}\n"
        "Outputs: {V: {Value: !Ref V, Export: {Name: !Sub '${AWS::StackName}-in'}}}\n"
    )
    notes = "".join(join([stack("app", app), stack("network", network)]).notes)
    assert "'(hidden)-in'" in notes and "hunter2" not in notes


def test_a_hidden_parameter_in_the_name_of_an_export_stays_hidden() -> None:
    text = (
        "Parameters: {P: {Type: String, NoEcho: true, Default: hunter2}}\n"
        "Resources: {T: {Type: 'AWS::SNS::Topic', Properties: {TopicName: !ImportValue"
        " {'Fn::Sub': '${P}-in'}}}}\n"
        "Outputs: {O: {Value: x, Export: {Name: !Sub '${P}-out'}}}\n"
    )
    notes = " ".join(join([stack("a", text), stack("b", text.replace("${P}-out", "b"))]).notes)
    assert "'(hidden)-in'" in notes and "hunter2" not in notes


# --- a variable that several functions share ----------------------------------------------

ROLE = """
  Role:
    Type: AWS::IAM::Role
    Properties: {AssumeRolePolicyDocument: {Statement: []}}
"""
GIVEN = f"""Resources:{ROLE}
  Table: {{Type: AWS::DynamoDB::Table, Properties: {{BillingMode: PAY_PER_REQUEST}}}}
  Bucket: {{Type: AWS::S3::Bucket}}
  Work:
    Type: AWS::Lambda::Function
    Properties:
      Role: !GetAtt Role.Arn
      Code: {{S3Bucket: example, S3Key: app.zip}}
      Environment:
        Variables: {{TABLE: !Ref Table}}
"""
GLOBALS = f"""Transform: AWS::Serverless-2016-10-31
Globals: {{Function: {{Environment: {{Variables: {{TABLE: !Ref Table}}}}}}}}
Resources:{ROLE}
  Table: {{Type: AWS::DynamoDB::Table, Properties: {{BillingMode: PAY_PER_REQUEST}}}}
  One: {{Type: AWS::Serverless::Function, Properties: {{Role: !GetAtt Role.Arn, CodeUri: ./one}}}}
  Two: {{Type: AWS::Serverless::Function, Properties: {{Role: !GetAtt Role.Arn, CodeUri: ./two}}}}
"""
TWICE = """Resources:
  One: {Type: AWS::CloudFormation::Stack, Properties: {TemplateURL: ./app.yaml}}
  Two: {Type: AWS::CloudFormation::Stack, Properties: {TemplateURL: ./app.yaml}}
"""


@pytest.mark.parametrize(
    ("stacks", "expected"),
    [
        ([stack("a", GIVEN)], ["a/Work"]),
        ([stack("a", GIVEN), stack("b", GIVEN)], ["a/Work", "b/Work"]),
        ([stack(n, GIVEN, file="app.yaml") for n in "ab"], ["a/Work", "b/Work"]),
        ([stack("main", TWICE), stack("app", GIVEN)], ["main/One/Work", "main/Two/Work"]),
        ([stack("a", GLOBALS)], []),
        ([stack("a", GLOBALS), stack("b", GLOBALS), stack("c", GIVEN)], ["c/Work"]),
        (
            [stack("a", GIVEN.replace("!Ref Table}", "!Ref Table, FILES: !Ref Bucket}"))],
            ["a/Work", "a/Work"],
        ),
    ],
    ids=["alone", "same line", "same file", "nested", "Globals", "Globals beside", "one line"],
)
def test_only_a_variable_from_globals_is_shared(stacks: Any, expected: list[str]) -> None:
    rules = [rule for rule in rules_for("production") if rule.id == "REL-039"]
    found = review("x", join(stacks), rules).findings
    assert sorted(finding.resource for finding in found) == expected
