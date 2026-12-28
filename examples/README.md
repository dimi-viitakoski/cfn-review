# Examples

Two small projects with mistakes that you can't see in any single file. Look at the reports first, or
[install the tool](../docs/quickstart.md) and review the projects yourself.

| Project | What's wrong with it | Report |
|---|---|---|
| [`shop`](shop/) | One template with two nested stacks. The database is in subnets with a route to the internet | [Read it here](reports/shop.md) or [open the HTML file](reports/shop.html) |
| [`stacks`](stacks/) | Three separate stacks, connected by `stacks.yaml`. A function can't reach the database it needs | [Read it here](reports/stacks.md) or [open the HTML file](reports/stacks.html) |

The HTML report is what you normally get. GitHub shows only its source code, so download the file and open it in your
browser. The Markdown version has the same findings, and GitHub shows it as a page.

[`github-actions.yml`](github-actions.yml) is a workflow to copy into your own repository. It
[reviews every pull request](../docs/manual.md#9-use-it-in-a-cicd-pipeline).
