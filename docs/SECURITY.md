# Security

You may review templates that somebody else wrote, so the tool treats every template and file name as hostile.

- [Report a security problem](#report-a-security-problem)
- [Protection measures](#protection-measures)
- [Known limits](#known-limits)
- [How it was tested](#how-it-was-tested)

## Report a security problem

Please don't open a public issue. On GitHub, open the **Security** tab of this repository and choose **Report a
vulnerability**. Only the maintainer can read what you write there.

These would be security problems:

- a template that runs code, reaches the network or changes a file
- a report that shows a password or another secret
- a template that makes an HTML report run a script
- a way out of the container

Please describe how to repeat it, with the smallest template that shows it. Leave out real account numbers and
passwords.

This is a spare-time project, so an answer can take a few days. Only the newest version gets corrections.

A finding that is wrong or missing isn't a security problem of the tool. For those, see
[how to report a mistake](CONTRIBUTING.md#report-a-mistake).

## Protection measures

| Danger | What stops it |
|---|---|
| A template tries to run code | The tool reads templates only as plain data |
| A template tries to send data out | The container has no network, and the tool never opens a connection |
| A template tries to change your files | The container can only read your project. Only the start script writes files: the report, the result for the next comparison, and a note about which project they belong to |
| Somebody finds a weak spot in Python | The image has only Python and the tool. It has no shell and no package manager, and doesn't run as root |
| A template never ends or fills the memory | There are limits on size and depth. A review stops after 300 seconds, and the start script allows 2 GB of memory |
| A template tries to change the report | The tool escapes its text in every format. The HTML page has no script and loads nothing |
| The report shows a secret | The tool hides the values of parameters that may be secret. If it crashes, it leaves out the error text, which may contain a value |
| Somebody changes a dependency | The tool uses one library. The image and all packages are pinned by checksum |

## Known limits

- **A project can bring its own exceptions.** If you got the project from somebody else, its
  `.cfn-review-exceptions.yaml` may already accept some findings. The report always lists them under "Accepted", so
  read that part too.
- **A rule can crash.** The other rules still report. The verdict is then never "Ready", and the exit code is never 0.
- **Without the container, there is no time limit on Windows.** Linux and macOS have it.
- **A folder that you may not open is left out.** You get a warning with its name.
- **The report contains names and lines from your templates.** Think about who gets to see it.

## How it was tested

We did this ourselves, in December 2026. No independent auditor has looked at the tool yet.

- We wrote 45 templates to break it, for example with 500,000 brackets, or with conditions that double 90 times. All of
  them end within 2 seconds. The worst ones are now tests, in `tests/test_hostile.py`.
- `tools/fuzz.py` damages thousands of sample templates and projects at random and checks every report format. We did
  the same with 19,000 exceptions files, `stacks.yaml` files and command lines.
- We tried every text pattern in the code with text that is made to slow it down.
- `tools/try-script.sh` starts the script in awkward places, such as folders with strange names, or without a place for
  the report.
- `tools/try-sudo.sh` starts it with `sudo` in a fresh Linux, and checks that every report belongs to the person.
- `tools/leaks.py` put a marked value in 3,900 places of sample templates that may hold a secret. No report showed one.
  It also reviews two copies of each template as one project, since an earlier version showed a secret in a message
  about two stacks.
- `tools/mutate.py` breaks the rules on purpose and checks whether a test notices.
- `tools/vulnerabilities.py` looks up known security problems in all packages. Repeat this one from time to time.
