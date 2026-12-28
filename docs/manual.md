# User manual

This manual explains everything the tool can do. If you haven't used it yet, do the [quick start](quickstart.md)
first. It takes a few minutes and uses the same example as this manual.

The commands are for Linux and Mac. On Windows, write `.\cfn-review` instead of `./cfn-review`.

**The basics**

1. [Set up your project](#1-set-up-your-project)
2. [Read the result](#2-read-the-result)
3. [Read the report](#3-read-the-report)
4. [Handle a finding](#4-handle-a-finding)
5. [Review again](#5-review-again)

**Additional functionality**

6. [Choose how strict the review is](#6-choose-how-strict-the-review-is)
7. [Compare environments](#7-compare-environments)
8. [Connect several stacks](#8-connect-several-stacks)
9. [Use it in a CI/CD pipeline](#9-use-it-in-a-cicd-pipeline)

**Reference**

- [All commands](#all-commands)
- [All options](#all-options)
- [Report location](#report-location)
- [Run it from any folder](#run-it-from-any-folder)
- [Update or uninstall](#update-or-uninstall)
- [Warnings](#warnings)

## 1. Set up your project

The tool reviews all templates in a folder as one system. So keep everything that you deploy together in one folder,
and nothing else. You can choose the names yourself. This layout works well:

```
projects/
  shop/                  # one project
    main.yaml            # the template that you deploy
    nested/
      network.yaml       # nested stacks, found through TemplateURL
      data.yaml
  blog/                  # another project
    blog.yaml
```

Files that aren't templates are ignored. If you keep two versions of the same stack, give each its own folder.
Otherwise the tool thinks that you deploy both.

Give the tool the folder, or a single template:

```bash
./cfn-review projects/shop
```

It first shows what it found:

```
shop  3 templates, reviewed together
  main.yaml
    nested/network.yaml  (nested stack Network)
    nested/data.yaml  (nested stack Data)

Review this? [Y/n]
```

If a file is missing or doesn't belong there, answer `n`, correct the folder and start again. The tool may also show
[warnings](#warnings) here.

SAM templates work too. The tool looks at the resources that AWS makes from them, so a finding can name `HelloRole`,
the role that SAM makes for the function `Hello`.

## 2. Read the result

The terminal shows a short result. The first line is the verdict:

| Verdict | Meaning |
|---|---|
| Not ready | There is at least one critical or high finding |
| Ready with fixes | The worst finding is medium |
| Ready | There are only low or info findings, or none |
| Not fully checked | A rule of the tool failed, so nobody knows. Please [report it](CONTRIBUTING.md#report-a-mistake) |

The verdict counts only what this tool checks. Run cfn-lint and checkov too, because they find other kinds of problems.

Each finding has one of five severities:

| Severity | Meaning | What to do |
|---|---|---|
| × Critical | Open to attack, or data may be lost | Fix it immediately |
| ▲ High | Broken or seriously weak | Fix it before you deploy |
| ◆ Medium | A real gap | Fix it before others rely on it |
| ● Low | Good practice | Fix it when convenient |
| i Info | Worth knowing | Nothing |

"Fix these first" names the places to start with, such as `examples/shop/nested/data.yaml:11`. The number is the line.
Many editors open the place when you click it in their terminal.

## 3. Read the report

The last line of the result says where the full report is. Open that file in your browser. It's a single file that
works offline, so you can also send it to somebody.

![A map of the report with the letters A to E](images/report.svg)

| Letter | Part | What you find there |
|---|---|---|
| A | The result | The verdict, and how many findings there are of each severity |
| B | Fix these first | The most severe findings. Among equal ones, those with the most resources come first |
| C | Where the findings are | How many each pillar of the Well-Architected Framework has, and each stack |
| D | All findings | Every finding with its explanation |
| E | Not checked | What the tool couldn't find out. It never guesses, so look at these yourself |

Open a finding to see its explanation:

![One finding with the numbers 1 to 4](images/finding.svg)

1. **What is wrong,** how severe it is, and the name of the rule. `main/Data/Subnets` is the resource `Subnets` in the
   nested stack `Data` of `main.yaml`.
2. **Why it matters:** what can happen if you leave it.
3. **Location:** the proof, step by step. Here the database uses a subnet group, the group contains a subnet, and that
   subnet has a route to the internet. Each step names its line.
4. **How to fix it,** with an example and a link to the AWS documentation. If the fix can cost money or interrupt
   something, it says so.

You can also ask for the explanation of any rule in the terminal. [All rules](rules.md) lists their names.

```bash
./cfn-review --explain SEC-006
```

## 4. Handle a finding

Usually you fix the template and review it again. But some findings are fine for you: a single small server can be the
right choice for a test. Then add a file called `.cfn-review-exceptions.yaml` to the project folder:

```yaml
rules:
  - match: OPS-001                # a rule, or a pattern such as OPS-*
    resource: main/Data/Database  # optional: only this resource
    action: suppress              # accept the finding
    reason: The alarms are in another template

  - match: SEC-015
    action: downgrade             # keep it, but with a lower severity
    to: info
    reason: Nothing else runs in this network
```

Every entry needs a reason. An accepted finding stays in the report under "Accepted", with your reason, so that nobody
forgets it. If several entries fit the same finding, the first one counts.

## 5. Review again

When you review a project again, the tool compares the result with the last one, for example `2 fixed, 1 new`. The
report lists both and marks the new findings.

A finding counts as fixed only when the tool could check the place again. These cases may surprise you:

- **You renamed a resource.** Its findings count as fixed, and those of the new name as new.
- **The tool has a new rule.** What it finds is counted on its own, because the problem itself may be old.
- **You used other options.** Reviews with another profile, scenario or parameter aren't compared.
- **Only the value of a secret changed.** The tool can't notice that, because it never saves such a value.

## 6. Choose how strict the review is

A profile lowers the severity of what matters less in your situation:

| Profile | For | What changes |
|---|---|---|
| `production` | Real systems. This is the default | Nothing is lowered |
| `personal` | Your own small projects | One NAT gateway for several zones is only an info |
| `learner-lab` | Labs in AWS Academy | Lowers what matters little in a lab, but never wasted money. Adds 6 rules about the limits of the lab |

```bash
./cfn-review projects/shop --profile learner-lab
```

Your own exceptions come before the profile:

![The rule sets the severity, then your exceptions or the profile may lower it](images/severity.svg)

## 7. Compare environments

Many templates have a parameter such as `Env` that decides what gets deployed. The tool uses the default value of each
parameter. To review the template with another value:

```bash
./cfn-review shop.yaml --param Env=prod
```

With scenarios, you review several cases at once and get one report:

```bash
./cfn-review shop.yaml --scenario dev:Env=dev --scenario prod:Env=prod
```

![One template is reviewed as dev and as prod, and both go into one report](images/scenarios.svg)

A problem that all scenarios have counts once. If only some have it, the finding says which.

- Repeat the name to give a scenario a second value: `--scenario prod:Env=prod --scenario prod:Size=large`.
- A name alone, such as `--scenario dev`, uses the defaults.
- Values from `--param` go to all scenarios.

If a parameter has no default and you don't give a value, the tool doesn't guess. It lists the checks that depend on it
under "Not checked".

## 8. Connect several stacks

The most serious mistakes are often between two stacks. The tool finds them only if it knows how the stacks are
connected, and there are three ways:

![Nested stacks are found by themselves, exports need the name of the stack, and values typed in by hand go into stacks.yaml](images/stacks.svg)

**Nested stacks** need nothing from you. The tool compares the end of each `TemplateURL` with the files in the folder.
It never downloads anything.

**Exports** often contain the name of the stack, as in `!Sub "${AWS::StackName}-Vpc"`. The tool then has to know that
name.

**Values that you type in** when you deploy, such as the address of a database, aren't in any template.

For the last two, add a file called `stacks.yaml` to the project folder. This one is from
[`examples/stacks`](../examples/stacks/):

```yaml
stacks:
  shop-network:              # the name of the stack in AWS
    template: network.yaml
  shop-data:
    template: data.yaml
  shop-app:
    template: app.yaml
    connect:                 # what you would type in by hand when you deploy
      DatabaseAddress: shop-data.Address
```

`connect` takes an output or a resource of another stack. You can also set `parameters` for one stack, and list
templates that others contain under `nested`.

Without this file, the example is "Ready with fixes". With it, the tool sees that a
function in one stack needs the database in another, and that the security group doesn't let it in. The verdict is
"Not ready".

If an import doesn't fit, a warning suggests the name that would. The tool assumes that all stacks are in one region of
one account.

## 9. Use it in a CI/CD pipeline

A pipeline can run the review for every change. Add `--yes`, so that the tool doesn't ask anything, and look at the
exit code:

| Code | Meaning |
|---|---|
| 0 | Nothing at the `--fail-on` severity or worse |
| 1 | At least one finding at that severity or worse, or a rule of the tool failed |
| 2 | A wrong option, a file that can't be read, or a review that took too long |

`--fail-on` is `high` unless you change it. With `--fail-on medium`, a medium finding also gives a 1.

**On GitHub,** copy [the example workflow](../examples/github-actions.yml) into `.github/workflows/` and change the
marked lines. It reviews every pull request, shows the full report on the summary page of the run, and sends the
findings to code scanning. A serious finding makes the check of a pull request red. On `main` the run stays green, and
you see the findings under code scanning. Give it folders, so that the templates of a project are reviewed together.

**For your own programs,** `--format json` gives [the JSON report](json-report.md), whose fields stay stable.

**To compare two reviews yourself,** save the first one with `--format json` and give that file to the next review with
`--since FILE`. The exit code stays the same.

## All commands

`PROJECT` is the folder of your project, or a single template.

| Command | What it does |
|---|---|
| `./cfn-review PROJECT` | Reviews the project and saves the full report |
| `./cfn-review PROJECT --check` | Only shows which files belong to the project and what looks odd |
| `./cfn-review --explain RULE` | Explains one rule, such as `REL-016` |
| `./cfn-review --coverage` | Lists the types of resources that the rules look at |
| `./cfn-review --help` | Shows a short help |
| `./cfn-review --version` | Shows the version |

## All options

Options go with a review, and you can combine them:

```bash
./cfn-review projects/shop --profile personal --param Env=prod --fail-on medium
```

These choose what the tool reviews:

| Option | What it does |
|---|---|
| `--param KEY=VALUE` | Sets the value of a parameter. You can repeat it |
| `--scenario NAME:KEY=VALUE` | Reviews the project with this value, under this name. You can repeat it |
| `--profile NAME` | `production`, `personal` or `learner-lab` |
| `--exceptions FILE` | Uses this file instead of `.cfn-review-exceptions.yaml` |
| `--time-limit SECONDS` | Stops a review that takes longer. The default is 300, and 0 means no limit |

These choose what you get:

| Option | What it does |
|---|---|
| `-y`, `--yes` | Starts without the question |
| `-o FILE`, `--output FILE` | Saves the HTML report as this file. The result isn't compared with the last one |
| `--format NAME` | Prints the report in the terminal instead: `markdown`, `json`, `sarif`, `html` or `summary` |
| `--fail-on SEVERITY` | From which severity the exit code is 1. The default is `high` |
| `--since FILE` | Compares with a report that you saved with `--format json` |

SARIF is the format of code scanning, such as GitHub's. Create it from the top folder of your repository, so that the
paths fit. To turn off colours, set `NO_COLOR=1`.

## Report location

Each project has its own folder in `cfn-reviews` in your home folder. On Windows, that's `C:\Users\you\cfn-reviews`.

| File | What it is |
|---|---|
| `report.html` | The report. The next review replaces it |
| `last.json` | The last result, to compare with |
| `project.txt` | Which project this folder belongs to |

If two projects have the same name, the second gets a folder such as `shop-2`. A project that you move or rename gets a
new folder too.

A report names the weak points of your templates, so don't put it in a public repository without checking what it says.

## Run it from any folder

**Linux or Mac:** link the script once, from the folder of the tool. Then `cfn-review` works everywhere:

```bash
mkdir -p ~/.local/bin && ln -s "$PWD/cfn-review" ~/.local/bin/
```

If your terminal says `command not found`, open a new one. On a Mac, you may have to add `~/.local/bin` to your `PATH`
first. If you start the tool with `sudo`, write the whole path, because `sudo` doesn't look in this folder.

**Windows:** search for "environment variables" in the Start menu, and add the folder of the tool to your `Path`. Then
open a new PowerShell window.

## Update or uninstall

To update, run `git pull` in the folder of the tool.

To remove it, delete three things: the folder of the tool, the folder `cfn-reviews` with your reports in your home
folder, and the Docker image. This shows the image, and `docker image rm` with its name and tag deletes it:

```bash
docker image ls cfn-review
```

## Warnings

A warning doesn't stop the review, but the tool can check less. These are the usual ones:

| Warning | What to do |
|---|---|
| a nested stack whose template was not given | Copy that template into the folder |
| a file can't be read | Look at the line it names. cfn-lint can help too |
| imports a value which no given stack exports | Add the template of the stack that exports it, or [its name](#8-connect-several-stacks) |
| isn't connected to the others | Nothing, if you deploy them together. If not, move it to its own folder |

If the tool doesn't start at all, see [Troubleshooting](quickstart.md#troubleshooting) in the quick start.
