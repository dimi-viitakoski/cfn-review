# Changelog

What changed for users in each version, newest first.

## What the version number promises

Versions follow [semantic versioning](https://semver.org), with three numbers such as 1.4.2:

| Number | Goes up when | What it means for you |
|---|---|---|
| The last | Mistakes were corrected | Update at any time |
| The middle | Something new was added, such as a rule or an option | Everything you use still works |
| The first | Something you may rely on has changed or is gone | Read the notes here before you update |

You can rely on the options, the exit codes, the names of the rules, the exceptions file, `stacks.yaml`, and the fields
of the [JSON report](docs/json-report.md).

**The findings can change with any version.** A new or corrected rule may find more or fewer problems in the same
template. So an update can turn a pipeline red. If you don't want that, stay on one version there until you have time
to look. The wording and the look of the reports can change too.

## 1.0.2, January 2027

- REL-039 no longer misses a missing permission when you review several stacks together, or when several variables are
  written on one line. So it can report more than before.

## 1.0.1, January 2027

- Each start is faster, because the tool is compiled when Docker prepares it. The first start after the update takes
  about a minute again.

## 1.0.0, December 2026

The first public version.

- Reviews CloudFormation and SAM templates offline, with 111 rules in the six pillars of the AWS Well-Architected
  Framework, and 6 more for the AWS Academy Learner Lab
- Reviews several templates as one system: nested stacks, exports, and values typed in by hand
- Compares environments such as `dev` and `prod` in one report
- Shows what changed since the last review
- Lets you accept a finding, with a reason
- Reports as HTML, Markdown, JSON and SARIF, and as a short summary in the terminal
- Runs in Docker on Linux, macOS and Windows, with an example for GitHub Actions
