# The JSON report

This page is for programs and AI agents that read the result of a review. For people, the
[user manual](manual.md) explains the HTML report.

```bash
./cfn-review examples/shop --format json
```

The report goes to the standard output, and messages go to the standard error. The
[exit codes](manual.md#9-use-it-in-a-cicd-pipeline) are the same as without `--format`.

**A stable format.** `schema` is the version of the format, now 1. New fields can appear at any time, so ignore what you
don't know. If a field is removed or gets another meaning, `schema` goes up.

## One finding

Shortened, from the example above:

```json
{
  "id": "SEC-006/main/Data/Subnets/SubnetIds",
  "rule": "SEC-006",
  "severity": "high",
  "resource": "main/Data/Subnets",
  "path": "SubnetIds",
  "line": 11,
  "file": "examples/shop/nested/data.yaml",
  "evidence": [
    {
      "line": 24,
      "file": "examples/shop/nested/data.yaml",
      "text": "main/Data/Database uses main/Data/Subnets"
    }
  ],
  "decision": null
}
```

| Field | What it holds |
|---|---|
| `id` | The identity of the finding: rule, resource and path. It stays the same in the next review |
| `rule` | The name of the rule. Its explanation is under `rules` |
| `severity` | `critical`, `high`, `medium`, `low` or `info`, after exceptions and the profile |
| `resource` | The resource, with the names of its stacks in front if there are several |
| `path` | The property, or an empty text for the whole resource |
| `line`, `file` | The place. `file` is there only when several stacks are reviewed together |
| `evidence` | The steps that prove it, each with its place and a `text` |
| `decision` | `null`, or why the severity isn't the usual one: the `source` (an exception or a profile), the `reason`, and what it `was` |
| `scenarios` | The scenarios that have this finding. Only there with several scenarios |
| `worst_in` | The scenario in which it's most severe, if that differs |

## The whole report

| Field | What it holds |
|---|---|
| `schema` | The version of this format |
| `tool` | The `name` and `version` of the tool |
| `template` | What was reviewed |
| `verdict` | `Not ready`, `Ready with fixes`, `Ready` or `Not fully checked` |
| `profile` | The profile that was used |
| `counts` | The number of findings of each severity |
| `findings` | All findings, as above |
| `accepted` | Findings that an exception accepts, in the same form |
| `rules` | Every rule that ran, with `title`, `pillar`, usual `severity`, `why`, `fix`, `example` and `docs`, a link to AWS |

**What the tool couldn't check.** A program should look at these too, because "Ready" doesn't cover them:

| Field | What it holds |
|---|---|
| `could_not_check` | Checks that depend on an unknown value, with a `reason`. `rule` is `null` if no rule could look at the resource |
| `not_looked_at` | Each `type` of resource without rules, and the `count` of such resources |
| `not_in_scenario` | Resources that a `condition` leaves out |
| `failed_rules` | Rules that crashed, with a `reason`. This is a mistake in the tool |

**Values and scenarios:**

| Field | What it holds |
|---|---|
| `scenario` | The values that were used, or `null` with several scenarios |
| `scenarios` | The same for each scenario, with its `name`. Empty when there is only one |

Both hold `changed`, the parameters you gave a value, `values`, those values, and `conditions_depend_on`, the
parameters that decide a condition. Values that may be secret are never shown.

**Only in some reviews:**

| Field | What it holds |
|---|---|
| `stacks` | The stacks reviewed together, each with its `name`, `template` and the stack it's `nested_in` |
| `missing_connections` | Links between stacks that the tool couldn't make |
| `since` | What changed since the review given with `--since` |

`since` holds the lists `fixed`, `new`, `more_severe` and `less_severe`, and the two numbers `from_new_rules` and
`accepted_or_not_checked_now`. If the two reviews can't be compared, it holds only a `problem`.

## The list of types

`--coverage --format json` prints which rules look at which types of resources. It has its own explanation in the field
`how_to_read`.
