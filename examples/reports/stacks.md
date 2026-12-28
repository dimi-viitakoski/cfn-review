# Review of stacks

**Not ready**, counting only the checks in this tool · 1 high · 1 medium · 1 low\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 1 medium |
| Security | nothing found |
| Reliability | 1 high |
| Performance Efficiency | nothing found |
| Cost Optimization | 1 low |
| Sustainability | nothing found |

| Stack | Template | Result |
|---|---|---|
| shop-network | examples/stacks/network.yaml | 1 high |
| shop-data | examples/stacks/data.yaml | 1 medium |
| shop-app | examples/stacks/app.yaml | 1 low |

Reviewed together, as stacks in one region of one account.

## High

### REL-040 Security groups that block a needed connection
**shop-network/DataGroup**, line 25 of examples/stacks/network.yaml

- Line 24 of examples/stacks/app.yaml: shop-app/Reader connects to shop-data/Database on port 3306
- Line 25 of examples/stacks/network.yaml: shop-network/DataGroup lets in nothing from shop-network/AppGroup on that port

**Why it matters:** The connection is never made: the client waits until it gives up, and there is no error that names the security group. Each group on its own looks fine.

**Fix:** Let the database's group in from the group of what really connects: with RDS Proxy that is the proxy, not the function. When a group lists its outgoing rules, it needs one for this port too. Answers need no rule. Changes work at once and stop nothing that runs.

    SecurityGroupIngress:
      - IpProtocol: tcp
        FromPort: 3306
        ToPort: 3306
        SourceSecurityGroupId: !GetAtt ProxyGroup.GroupId

[AWS documentation](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-proxy-creating.html)

## Medium

### OPS-001 No alarm when something breaks
**shop-data/Database**, line 10 of examples/stacks/data.yaml

- Line 10 of examples/stacks/data.yaml: no alarm in these stacks would report a problem with shop-data/Database
- Line 15 of examples/stacks/app.yaml: no alarm in these stacks would report a problem with shop-app/Reader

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
**shop-app/Reader**, line 15 of examples/stacks/app.yaml

- Line 15 of examples/stacks/app.yaml: this template has no log group for shop-app/Reader

**Why it matters:** Lambda writes logs on every call, and CloudWatch keeps them forever unless you set a limit. You pay for all that storage every month, for logs nobody reads any more.

**Fix:** Add a log group with the function's name and a retention time. If the function has already run, that group exists and creating it fails: import it into the stack, or set its retention outside the template. Logs older than the limit are deleted.

    WorkerLogs:
      Type: AWS::Logs::LogGroup
      Properties:
        LogGroupName: !Sub /aws/lambda/${Worker}
        RetentionInDays: 30

[AWS documentation](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html)
