# cfn-review

![Version](https://img.shields.io/github/v/tag/dimi-viitakoski/cfn-review?label=version&color=007ec6)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Runs on Docker](https://img.shields.io/badge/runs_on-Docker-2496ED?logo=docker&logoColor=white)
![Built with Claude Code](https://img.shields.io/badge/built_with-Claude_Code-D97757?logo=claude&logoColor=white)
![Helped by DeepSeek](https://img.shields.io/badge/helped_by-DeepSeek-4D6BFE?logo=deepseek&logoColor=white)
![For AWS CloudFormation](https://img.shields.io/badge/AWS-CloudFormation-FF9900)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-007ec6)](LICENSE)
![Status: complete](https://img.shields.io/badge/status-complete-brightgreen)

A command-line tool that reads your AWS CloudFormation templates and reports design problems. For each one it tells you
what is wrong, why it matters and how to fix it, and which pillar of the AWS Well-Architected Framework it belongs to.

It reads all resources together, across nested stacks and files. That way it can find a database in a subnet that routes
to the internet, or a function whose role lacks a right it needs.

In the terminal, you see the verdict and what to fix first:

![The result in the terminal: not ready, with one high, one medium and one low finding](docs/images/terminal.svg)

In the full report, each finding shows the steps that led to it:

![A finding: a database in a public subnet, with the lines in two templates that prove it](docs/images/finding.png)

You can [read a whole example report](examples/README.md) without installing anything.

It works offline, never calls AWS and never changes your templates.

## Disclaimer

Here's my classic disclaimer 🙂 I'm not a software developer in the traditional sense. I work with infrastructure, and I
know enough about software development to point my agents at a task and get a somewhat working thing on a semi-consistent
basis.

That being said, I'm an AWS Certified Solutions Architect, so I can vouch for what this tool checks and why it's useful.
My goal was a lightweight, fast and deterministic review tool that cross-checks the relationships between resources and
stacks. It isn't made to replace tools such as cfn-lint and checkov, but to add another layer to the validation of
CloudFormation templates. It's also [AI-friendly](AGENTS.md): an agent can run each layer and then give you one unified
report.

I believe it's most useful for cloud learners, though professional architects can find it handy as well. I enjoy making
tools for myself and sharing them, so use it, change it and tell me what could be better.

## Getting started

You need git, [Docker](https://docs.docker.com/get-started/get-docker/) and a terminal on Linux, macOS or Windows. Get
the tool:

```bash
git clone https://github.com/dimi-viitakoski/cfn-review.git
```

```bash
cd cfn-review
```

Then give it the folder with your templates:

```bash
./cfn-review ~/projects/my-project
```

On Windows, write `.\cfn-review C:\projects\my-project` in PowerShell. The first start takes about a minute, because
Docker prepares the tool.

You get a short summary in the terminal, and the full report as an HTML file in `cfn-reviews` in your home folder.

If you're new, the [quick start](docs/quickstart.md) shows each step with pictures, from installing Docker to fixing a
mistake in an example. The [user manual](docs/manual.md) explains everything else.

## What it checks

The [111 rules](docs/rules.md) cover about 30 services, from EC2 and RDS to Lambda and Glue.
Any rule can explain itself:

```bash
./cfn-review --explain REL-016
```

Use it next to [cfn-lint](https://github.com/aws-cloudformation/cfn-lint) and
[checkov](https://github.com/bridgecrewio/checkov), not instead of them:

| Tool | Main question |
|---|---|
| cfn-lint | Is the template valid, and will CloudFormation accept it? |
| checkov | Is each resource configured securely? |
| [cloudformation-validate](https://github.com/aws-cloudformation/cloudformation-validate) | Much of what cfn-lint checks, but faster, plus some security checks |
| cfn-review | Do the resources work together, safely and reliably? |

There is some overlap. [Common mistakes](docs/common-mistakes.md) shows which tool finds what.

## Limitations

- **Your AWS account.** It reads only templates, so it can't see changes that somebody made in the console.
- **Other formats.** It reads CloudFormation and SAM, not Terraform.
- **Values known only at deploy time.** The tool never guesses. It lists what it couldn't check and why.
- **Types without rules.** The tool knows
  [153 types of resources](docs/rules.md#supported-resource-types). If your template has others, the
  report names them under "Types without rules". Check those yourself or
  [write a rule](docs/CONTRIBUTING.md#add-a-rule).
- **Other systems.** It was tested on Linux Mint, in WSL, on an Intel Mac with Colima and Docker Desktop, and on Windows
  with PowerShell 5.1.

So "Ready" means that this tool found nothing you have to fix first. It doesn't mean that the design has no problems.

## Documentation

**Using the tool**

- [Quick start](docs/quickstart.md): from installing Docker to fixing a first mistake
- [User manual](docs/manual.md): read the report, accept a finding, connect stacks, and all commands and options
- [All rules](docs/rules.md): what the tool finds, and in which types of resources
- [Common mistakes](docs/common-mistakes.md): what often goes wrong with each AWS service, and which tool notices it
- [Examples](examples/README.md): two small projects with their reports

**Automation and AI agents**

- [Guide for AI agents](AGENTS.md): use the tool together with cfn-lint and checkov, or work on its code
- [The JSON report](docs/json-report.md): every field

**Contributing**

- [Contributing](docs/CONTRIBUTING.md): report a mistake, add a rule, or find an idea
- [How it works internally](docs/how-it-works.md): the steps of a review and the design principles

**About the project**

- [Security](docs/SECURITY.md): what protects you, and how to report a problem
- [Changelog](CHANGELOG.md): what's new, and what the version number promises

## Licence

[MIT](LICENSE). You may use, change and share it, also at work, as long as the licence text stays with it.
