# Review of weak-events.yaml

**Ready with fixes**, counting only the checks in this tool · 3 medium · 1 low · 1 info\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 1 medium |
| Security | 1 medium |
| Reliability | 1 medium |
| Performance Efficiency | nothing found |
| Cost Optimization | 1 low |
| Sustainability | 1 info |

## Fix these first

1. **No alarm when something breaks** (medium, OPS-001): Resize
2. **Lambda function that loses failed events** (medium, REL-005): Resize
3. **Service permission without a source restriction** (medium, SEC-004): RemovedPolicy

## Medium

### OPS-001 No alarm when something breaks
**Resize**, line 13

- Line 13: no alarm in this template would report a problem with Resize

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

### REL-005 Lambda function that loses failed events
**Resize**, line 13

- Line 9: Uploads calls Resize and doesn't wait for the result
- Line 13: Resize has no dead-letter queue or on-failure destination

**Why it matters:** Nobody waits for the result of this function. When it keeps failing, Lambda tries twice more by default and then throws the event away: an order, file or message is lost, or a planned run is skipped.

**Fix:** Give the function a dead-letter queue or an on-failure destination, so failed events are kept and can be tried again. Its role needs permission to send there, and somebody must look at the queue.

    DeadLetterConfig:
      TargetArn: !GetAtt FailedEvents.Arn

[AWS documentation](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html)

### SEC-004 Service permission without a source restriction
**RemovedPolicy**, line 37

- Line 37: RemovedPolicy lets an AWS service in without saying for whom

**Why it matters:** The policy trusts an AWS service, but that service works for every AWS customer. Someone with another account could make it use your queue, topic or bucket if they know its name.

**Fix:** Add a condition with aws:SourceArn, or with aws:SourceAccount if more than one of your resources sends something. A wrong value silently stops the messages, so test it. Some services support only one of the two.

    Condition:
      ArnLike:
        aws:SourceArn: !Ref Orders

[AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)

## Low

### COST-002 Lambda logs kept forever
**Resize**, line 13

- Line 13: this template has no log group for Resize

**Why it matters:** Lambda writes logs on every call, and CloudWatch keeps them forever unless you set a limit. You pay for all that storage every month, for logs nobody reads any more.

**Fix:** Add a log group with the function's name and a retention time. If the function has already run, that group exists and creating it fails: import it into the stack, or set its retention outside the template. Logs older than the limit are deleted.

    WorkerLogs:
      Type: AWS::Logs::LogGroup
      Properties:
        LogGroupName: !Sub /aws/lambda/${Worker}
        RetentionInDays: 30

[AWS documentation](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html)

## Info

### SUS-001 Lambda function that could run on arm64
**Resize**, line 13

- Line 13: Resize runs on x86\_64

**Why it matters:** AWS's own arm64 processors usually do the same work for less money and energy. Nothing is wrong with x86_64: this is an easy thing to try.

**Fix:** Set the architecture to arm64 and test the function. Plain Python or Node.js code usually runs unchanged. Compiled code, layers and libraries with compiled parts must be made for arm64 too, or the function fails when it starts.

    Architectures:
      - arm64

[AWS documentation](https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html)
