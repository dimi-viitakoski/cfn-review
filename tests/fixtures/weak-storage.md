# Review of weak-storage.yaml

**Not ready**, counting only the checks in this tool · 1 critical · 1 medium · 3 low · 1 info\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 1 medium |
| Security | 1 critical, 1 low |
| Reliability | nothing found |
| Performance Efficiency | nothing found |
| Cost Optimization | 2 low |
| Sustainability | 1 info |

## Fix these first

1. **Secret in the template** (critical, SEC-003): Report
2. **No alarm when something breaks** (medium, OPS-001): Report

## Critical

### SEC-003 Secret in the template
**Report**, line 33

- Line 33: the environment variable DB\_PASSWORD is a secret in plain text

**Why it matters:** Everyone who can read this file, its Git history or the stack can use the secret. Deleting it from the file later doesn't take it back.

**Fix:** Change the secret first, because you must treat it as leaked. Then keep the new one in AWS Secrets Manager and refer to it from the template. GenerateSecretString creates one that nobody has seen. A Lambda function should read the secret while it runs instead of getting it in a variable, and a container gets it through Secrets instead of Environment. NoEcho hides a value in the console, but not in this file. Each secret in Secrets Manager has a small monthly price.

    MasterUsername: "{{resolve:secretsmanager:example/database:SecretString:username}}"
    MasterUserPassword: "{{resolve:secretsmanager:example/database:SecretString:password}}"

[AWS documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/security-best-practices.html#creds)

## Medium

### OPS-001 No alarm when something breaks
**Report**, line 24

- Line 24: no alarm in this template would report a problem with Report

**Why it matters:** If this stops working at night, nothing in the template tells you. You find out when somebody complains, and until then it stays broken.

**Fix:** Start with one CloudWatch alarm on what matters most, such as failed calls or a full disk, and send it somewhere you look, for example an SNS topic with your email address. Each alarm has a small monthly price. If your alarms are in another template, accept this finding with an exception.

    WorkerFails:
      Type: AWS::CloudWatch::Alarm
      Properties:
        Namespace: AWS/Lambda
        MetricName: Errors
        Dimensions:
          - Name: FunctionName
            Value: !Ref Worker
        Statistic: Sum
        Period: 300
        EvaluationPeriods: 1
        Threshold: 1
        ComparisonOperator: GreaterThanOrEqualToThreshold
        TreatMissingData: notBreaching
        AlarmActions:
          - !Ref Alerts

[AWS documentation](https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/ops_workload_observability_create_alerts.html)

## Low

### COST-002 Lambda logs kept forever
**Report**, line 24

- Line 24: this template has no log group for Report

**Why it matters:** Lambda writes logs on every call, and CloudWatch keeps them forever unless you set a limit. You pay for all that storage every month, for logs nobody reads any more.

**Fix:** Add a log group with the function's name and a retention time. If the function has already run, that group exists and creating it fails: import it into the stack, or set its retention outside the template. Logs older than the limit are deleted.

    WorkerLogs:
      Type: AWS::Logs::LogGroup
      Properties:
        LogGroupName: !Sub /aws/lambda/${Worker}
        RetentionInDays: 30

[AWS documentation](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html)

### COST-003 Versioned bucket that keeps old versions forever
**Website**, line 7

- Line 7: Website keeps old versions of its files
- Line 4: no lifecycle rule of Website deletes old versions

**Why it matters:** With versioning, S3 keeps the old version of every file that you change or delete, and you pay for it like for any other file. Without a lifecycle rule, old versions pile up forever.

**Fix:** Add a lifecycle rule that deletes old versions after a number of days. After that time they can't be restored, so choose one that is long enough to notice a mistake.

    LifecycleConfiguration:
      Rules:
        - Id: DeleteOldVersions
          Status: Enabled
          NoncurrentVersionExpiration:
            NoncurrentDays: 30

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)

### SEC-007 Resource policy open to everyone
**WebsitePolicy**, line 19

- Line 19: WebsitePolicy allows everyone, with no condition on who it is
- Line 8: it's a website, unlocked in the template, and everyone can only read

**Why it matters:** Anyone with an AWS account, and for a bucket often anyone at all, can do what this policy allows. They might read your files, or fill your queue with messages that you pay for.

**Fix:** Name the account or role that needs access, or add a condition such as aws:SourceArn or aws:PrincipalOrgID. Everyone else loses access at once. For a public website, put CloudFront in front of a private bucket. If the bucket must be public, accept this finding with an exception.

    Principal:
      AWS: arn:aws:iam::123456789012:root

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

## Info

### SUS-001 Lambda function that could run on arm64
**Report**, line 24

- Line 24: Report runs on x86\_64

**Why it matters:** AWS's own arm64 processors usually do the same work for less money and energy. Nothing is wrong with x86_64: this is an easy thing to try.

**Fix:** Set the architecture to arm64 and test the function. Plain Python or Node.js code usually runs unchanged. Compiled code, layers and libraries with compiled parts must be made for arm64 too, or the function fails when it starts.

    Architectures:
      - arm64

[AWS documentation](https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html)
