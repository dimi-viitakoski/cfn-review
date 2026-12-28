# Contributing

Corrections, new rules and questions are welcome. For a new rule or a larger change, please open an issue first, so
that you don't build something that cfn-lint or checkov already does.

[How it works internally](how-it-works.md) explains the steps of a review and the design principles.

- [Report a mistake](#report-a-mistake)
- [Set up](#set-up)
- [Principles for rules](#principles-for-rules)
- [Add a rule](#add-a-rule)
- [Severities](#severities)
- [Checks after other changes](#checks-after-other-changes)
- [Development tools](#development-tools)
- [Ideas](#ideas)

## Report a mistake

The most useful reports are a **false alarm** (the tool reports something that is fine) and a **miss** (it stays silent
about a real problem). Please include:

- the smallest template that shows it, without account numbers, names or passwords
- the rule, such as `SEC-006`
- what you expected, with a link to the AWS documentation if you have one

## Set up

You need git and Docker. Everything else runs in a container, so there is nothing to install.

```bash
docker compose run --rm test
```

This runs all tests, and checks the style and the types of the code. To tidy the code before a commit:

```bash
docker compose run --rm format
```

## Principles for rules

- **Never guess.** A parameter without a default is unknown. If the answer depends on it, the rule doesn't report a
  problem. It says that it couldn't check.
- **Few false alarms.** People stop reading a report with many wrong findings. Every rule has a template that must not
  trigger it.
- **Offline.** No calls to AWS and no network. Templates come from strangers, so the tool only reads them.
- **Nothing twice.** If cfn-lint or checkov already reports exactly the same, we don't build it.

## Add a rule

[`rules/sec_001.py`](../cfn_review/rules/sec_001.py) is a good one to copy. If your rule looks at only one setting, it's
a row in [`settings.py`](../cfn_review/settings.py) instead of a new file.

1. **Write the rule.** It has an id, a title, a pillar, a severity, why it matters, how to fix it, an example, and a
   link to the AWS page that supports it. Check that the page really says so.
2. **Explain it to somebody who is learning AWS.** Say first what goes wrong. In the fix, name what it can cost or
   break, such as downtime or a replaced database.
3. **Add three templates** in `tests/rules/YOUR-RULE/`:

   | File | What it shows |
   |---|---|
   | `bad.yaml` | The mistake. Mark the line with a comment such as `# expect: high` |
   | `good.yaml` | The correct way, with the example from your rule word for word |
   | `unknown.yaml` | A value that can't be known, if your rule depends on one. Mark it with `# expect: unknown` |

   The tests find these files by themselves. Use `123456789012` as the account number and made-up names.
4. **Update the lists.** Add a row with its title to [All rules](rules.md), the new number of rules to the README,
   and run this:

   ```bash
   docker compose run --rm -T --entrypoint python test tools/regen.py | python3 -I tools/regen.py --write
   ```

5. **Run all tests.**

## Severities

| Severity | When |
|---|---|
| Critical | Somebody can attack it now, or data will probably be lost |
| High | The deployment fails, or there is a serious weakness |
| Medium | A gap that matters as soon as others rely on it |
| Low | Good practice |
| Info | Worth knowing, no action needed |

## Checks after other changes

| If you changed | Also run |
|---|---|
| A start script | Change the other one too: `cfn-review` for Linux and macOS, `cfn-review.windows.ps1` for Windows. Then run `bash tools/try-script.sh`, `bash tools/try-sudo.sh` and, in PowerShell, `tools/try-script.ps1` |
| How templates are read or joined | `tools/fuzz.py` |
| What a report shows | `tools/leaks.py`, which checks that no report shows a secret |
| A picture in a guide | Change it in `tools/pictures.py` and start that. It draws all pictures again |

## Development tools

Everything in `tools/` is only for development. The first lines of each file show how to start it.

| To find out | Use |
|---|---|
| whether a change adds or removes findings in many templates | `sweep.py`, and `systems.py` for whole projects |
| whether the tests of a rule notice a mistake in it | `mutate.py`, `shake.py` |
| whether damaged templates can crash the tool | `fuzz.py` |
| whether joining stacks changes the findings | `cut.py` |
| whether a report can show a secret | `leaks.py` |
| how fast it is | `bench.py` |
| whether a package has a known security problem | `vulnerabilities.py` |
| whether the start scripts work | `try-script.sh`, `try-sudo.sh`, `try-script.ps1` |

Two tools write files that you shouldn't change by hand: `regen.py` writes the example reports and the coverage
list, and `pictures.py` draws the pictures of the guides.

## Ideas

Nobody is working on these yet, and there are no dates. If you'd like to try one, open an issue first.

- Install the tool as a normal package, without Docker
- Write a first `stacks.yaml` from what the tool finds in a folder
- Read the values of an environment from a parameter file, such as `prod.json`
- Use another profile for each scenario, such as `personal` for `dev`
- Look at more SAM types, such as `StateMachine` and `Connector`
- Follow `Fn::GetStackOutput` to a stack in another region
- Turn an open point in [Common mistakes](common-mistakes.md) into a rule
