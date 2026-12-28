# Quick start

cfn-review reads your CloudFormation templates and tells you what's wrong with the design, before you deploy it.

This guide takes you through a first review. You'll check a small example project, fix one mistake in it, and review it
again to see that the problem is gone. You don't need an AWS account.

![Your templates go into the tool, which has no network and never changes your files. A short summary and a full report come out](images/how-it-works.svg)

1. [Install Docker](#1-install-docker)
2. [Get the tool](#2-get-the-tool)
3. [Review the example](#3-review-the-example)
4. [Fix a mistake](#4-fix-a-mistake)
5. [Review your own project](#5-review-your-own-project)

If a step doesn't work, see [Troubleshooting](#troubleshooting).

## 1. Install Docker

You need **git** and **Docker**. Docker runs the tool in a container, the closed box in the picture above.

**Windows or Mac:** install [Docker Desktop](https://docs.docker.com/get-started/get-docker/) and start it. A Mac needs
macOS 12.3 or newer.

**Linux:** install [Docker Engine](https://docs.docker.com/engine/install/). Then start it, and allow your user to use
it:

```bash
sudo systemctl enable --now docker
```

```bash
sudo usermod -aG docker $USER
```

Log out and back in, or the second command has no effect.

> The second command gives your user as much power over the computer as an administrator has. If you'd rather not, skip
> it and put `sudo` in front of `./cfn-review`.

Check that Docker is ready. This should print a client and a server version:

```bash
docker version
```

## 2. Get the tool

```bash
git clone https://github.com/dimi-viitakoski/cfn-review.git
```

```bash
cd cfn-review
```

## 3. Review the example

The example is a small shop with a network and a database.

| Linux or Mac | Windows, in PowerShell |
|---|---|
| `./cfn-review examples/shop` | `.\cfn-review examples\shop` |

The first start takes about a minute and needs the internet, because Docker prepares the tool. After that, a review
takes a few seconds and works offline.

The tool shows which files belong together and asks whether that's right. Press Enter, and you see the result:

![The result in the terminal, with numbers on four parts](images/result.svg)

1. **The verdict.** This shop isn't ready to deploy.
2. **How many problems** there are, and how urgent they are.
3. **What to fix first,** with the file, the line and the name of the rule.
4. **The full report.** Open this file in your browser. It explains every problem and shows how to fix it.

## 4. Fix a mistake

The report says "Database in a public subnet". You can't see that in the file of the database, because the route to the
internet is in the file of the network:

![Before: the internet gateway, the route ToInternet, the subnets and the database are connected. After: the route is gone](images/shop.svg)

Copy the example, so that the original stays as it is:

| Linux or Mac | Windows, in PowerShell |
|---|---|
| `cp -r examples/shop my-shop` | `Copy-Item -Recurse examples\shop my-shop` |

Review the copy once with `./cfn-review my-shop`. Then open `my-shop/nested/network.yaml`, delete these four lines and
save the file:

```yaml
  ToInternet:
    Type: AWS::EC2::Route
    DependsOn: Attachment
    Properties: {RouteTableId: !Ref Routes, DestinationCidrBlock: 0.0.0.0/0, GatewayId: !Ref Gateway}
```

Nothing else in this shop needs that route. In a real project, you'd give the database private subnets of its own.

Review the copy again. The verdict is now "Ready with fixes", and the tool tells you what changed:

```
Since the last review:  1 fixed
```

You can delete the folder `my-shop` now.

## 5. Review your own project

Put everything that you deploy together in one folder, and give the tool that folder:

```bash
./cfn-review ~/projects/my-project
```

If you use an AWS Academy Learner Lab, add `--profile learner-lab`. The tool then also checks the limits of the lab.

The [user manual](manual.md) explains the rest: how to read the report, accept a finding that is fine for you,
review several stacks together, and start the tool from any folder.

## Troubleshooting

| What you see | What to do |
|---|---|
| `Docker is needed` | Install Docker, as in [step 1](#1-install-docker). If you just did, open a new terminal |
| `you may not use Docker yet` | On Linux, run the second command of step 1, then log out and back in |
| `Docker doesn't answer` | Start Docker Desktop and wait until it's ready. With Colima on a Mac, run `colima start`. On Linux, run `sudo systemctl start docker` |
| `the tool can't be prepared` | The first start needs the internet. Check your connection and start again |
| `Docker can't see that folder` | Move the project into your home folder, or share its folder in the settings of Docker |
| `Permission denied` for `./cfn-review` | The file lost its right to start. Run `chmod +x cfn-review` once |
| `no CloudFormation template` | A template needs a `Resources` section and ends in `.yaml`, `.yml`, `.json` or `.template` |
