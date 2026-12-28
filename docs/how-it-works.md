# How it works internally

This page is for people who change the code, or want to know what happens during a review. To use the tool, read the
[user manual](manual.md).

- [How a review runs](#how-a-review-runs)
- [Design principles](#design-principles)
- [Several stacks](#several-stacks): how they're joined, and what that asks of a rule
- [Speed and memory use](#speed-and-memory-use)

## How a review runs

![A review in eight steps, from the template to the report](images/pipeline.svg)

| Step | Files | What it does |
|---|---|---|
| Read | `template.py`, `sam.py` | Reads the YAML or JSON as plain data, with line numbers. Turns SAM types into the resources that AWS makes from them |
| Join | `naming.py`, `join.py` | Puts each template under the name of its stack and connects them. Only for several stacks |
| Resolve | `resolve.py`, `scenarios.py` | Turns `Ref`, `Sub`, `If` and the others into a value, a link to a resource, or `Unknown` |
| Network | `network.py` | Works out which subnets are public, from routes and gateways |
| Rules | `rules/`, `settings.py`, `engine.py` | Runs each rule on its own. If one crashes, the others still report |
| Merge | `merge.py` | Joins the results of several scenarios |
| Judge | `policy.py`, `since.py` | Applies exceptions and the profile, and compares with the last review |
| Report | `report/` | Writes HTML, Markdown, JSON, SARIF or the short summary |

The other files in `cfn_review/` hold knowledge that several rules share, such as `permissions.py` for what a role may
do. The first lines of each file say what it's for.

## Design principles

- **The same input gives the same findings.** A review uses no clock, no chance, no network and no AI.
- **Each step knows only the one before it.** Rules never see YAML, and reports never see the template.
- **A check answers yes, no or unknown.** A rule reports only what it can show. If an unknown value would decide the
  result, the report lists it under "Not checked".
- **Rules state facts, and `policy.py` decides how much they matter.** Rules know nothing about profiles.
- **A finding keeps its identity:** the rule, the resource and the property. That's how two reviews can be compared.

## Several stacks

Three files make this possible:

- `stack_list.py` reads which stacks the user gives
- `naming.py` puts each template under the name of its stack
- `join.py` connects the stacks

### Approach

**Join first, then review.** The tool resolves each template on its own and joins them all into one
`Architecture`. The rules work as before, because they follow links and never ask where a link comes from.

```
network.yaml ─► resolve ─┐
data.yaml    ─► resolve ─┼─► join ─► one Architecture ─► rules ─► report
app.yaml     ─► resolve ─┘
```

In a template on its own, an import is `Unknown`. After joining, it's a link, like a `Ref` in the same template.

### How stacks connect

| Connection | In the template | How it's joined |
|---|---|---|
| Export | `Fn::ImportValue` and `Outputs.Export.Name` | the same name on both sides |
| Nested stack | `AWS::CloudFormation::Stack` with `Parameters`, and `Outputs.Name` | the parent's values go into the child, its outputs come back |
| By hand | a parameter such as `VpcId` | only when `stacks.yaml` says so: `VpcId: network.VpcId` under `connect` |

- **Never guess by name.** Two stacks that both have a `VpcId` may mean two different VPCs.
- **Export names often contain the stack name** (`!Sub "${AWS::StackName}-VpcId"`), so `stacks.yaml` gives each stack
  its name. Without the name, that import stays unknown, and the report says why.
- **A nested template** is read only when it's among the files the user gave. The tool never downloads a
  `TemplateURL`.

### What joining changes

- A resource gets the name of its stack: `network/Vpc`. With one template, nothing changes.
- A line number gets its file. Findings keep a stable identity: rule, stack and resource, property.
- The tool works out a value from another stack only when something needs it, so the order of the files doesn't
  matter. A loop stays unknown.
- Exports are compared after resolving. Two exports with the same name can't exist in one region, so
  that's an error when a given stack imports something, because the tool doesn't pick one of them. Otherwise it's a
  warning.

### Requirements for new rules

1. **Follow links, never names.** Use `target_of`, `Functions.find` and the other helpers.
2. **"Missing" needs proof.** Before a rule says that nothing does something, it asks whether something
   outside the template could: `uses.is_passed_on` for a resource that an output hands on, and
   `architecture.generated` for resources that are made at deploy time.
3. **Something that comes from outside is unknown, not wrong.** A role given as a parameter may well have
   the right permission.
4. **Take text and lines only through `Evidence`,** so that the file name can be added in one place.
5. **No rule reads `architecture.written` to find connections:** it's one template's text.

Point 2 matters most. With more stacks, more values are known, so a "Could not check" can become a finding or
disappear. But a finding in one stack must never turn out to be wrong when the others are added.

### Design decisions

- **A folder is enough for simple projects.** Only names, connections by hand and parameters of one stack need a
  `stacks.yaml`.
- **One verdict for everything,** and a table with the result of each stack.
- **One region of one account.** The report says so.
- **An output that nobody reads may be for a stack that the user didn't give.** Then no rule says "nothing uses
  this". If one of the given stacks reads the output, a rule may say it.
- **A stack is made after the stacks that it gets values from.** Rules about the order of creation use that.

### How it's tested

`tools/cut.py` cuts every sample template into two stacks, joins them again and compares the findings with
those of the whole template. It also gives every template a stack name, which must not change the findings.

### Known limits

- A start-up script inside `Fn::Base64` that uses a value from another stack isn't followed.
- StackSets, and stacks in other regions or accounts, aren't connected.

## Speed and memory use

`tools/bench.py` always measures the same input. These are the best of three runs on a laptop with 4 cores:

| Input | Time | Memory |
|---|---|---|
| 1 template, 5 resources | 0.1 s | 24 MB |
| 1 template, 500 resources, the most that AWS allows | 0.2 s | 29 MB |
| 90 stacks, 9,000 resources | 2.5 s | 181 MB |
