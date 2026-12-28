# Review of shop

**Not ready**, counting only the checks in this tool · 1 high · 1 medium · 1 low\
**Types without rules:** AWS::CloudFormation::Stack (2). The tool has no rules for these types, so check them yourself\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 1 medium |
| Security | 1 high, 1 low |
| Reliability | nothing found |
| Performance Efficiency | nothing found |
| Cost Optimization | nothing found |
| Sustainability | nothing found |

| Stack | Template | Result |
|---|---|---|
| main | examples/shop/main.yaml | nothing open |
| main/Network | examples/shop/nested/network.yaml (nested) | 1 low |
| main/Data | examples/shop/nested/data.yaml (nested) | 1 high, 1 medium |

Reviewed together, as stacks in one region of one account.

## High

### SEC-006 Database in a public subnet
**main/Data/Subnets**, line 11 of examples/shop/nested/data.yaml

- Line 24 of examples/shop/nested/data.yaml: main/Data/Database uses main/Data/Subnets
- Line 4 of examples/shop/nested/data.yaml: main/Data/Subnets contains main/Network/SubnetA
- Line 25 of examples/shop/nested/network.yaml: main/Network/SubnetA uses route table main/Network/Routes
- Line 24 of examples/shop/nested/network.yaml: main/Network/Routes has a route to an internet gateway
- Line 4 of examples/shop/nested/data.yaml: main/Data/Subnets contains main/Network/SubnetB
- Line 28 of examples/shop/nested/network.yaml: main/Network/SubnetB uses route table main/Network/Routes

**Why it matters:** In a public subnet, only the settings of the database keep the internet out: a public address and an open security group are enough to expose it. A private subnet has no direct route to the internet, so the same mistakes don't expose it.

**Fix:** Use only private subnets in the subnet group, in at least two Availability Zones. Changing the subnet group of an existing database can cause downtime, and anything that connects from outside the VPC loses access.

    SubnetIds:
      - !Ref PrivateSubnetA
      - !Ref PrivateSubnetB

[AWS documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-46)

## Medium

### OPS-001 No alarm when something breaks
**main/Data/Database**, line 12 of examples/shop/nested/data.yaml

- Line 12 of examples/shop/nested/data.yaml: no alarm in these stacks would report a problem with main/Data/Database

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

### SEC-015 Database open to the whole network
**main/Network/DatabaseGroup**, line 37 of examples/shop/nested/network.yaml

- Line 37 of examples/shop/nested/network.yaml: main/Network/DatabaseGroup lets the whole VPC in
- Line 25 of examples/shop/nested/data.yaml: main/Data/Database uses main/Network/DatabaseGroup

**Why it matters:** Every server, container and function in the VPC can reach the database, even those that have nothing to do with it. If somebody breaks into one of them, the database is the next step.

**Fix:** Allow only the security group of the application, instead of an address range. The database keeps running, but anything else that connects today is cut off, so first check who does.

    SecurityGroupIngress:
      - IpProtocol: tcp
        FromPort: 5432
        ToPort: 5432
        SourceSecurityGroupId: !GetAtt AppGroup.GroupId

[AWS documentation](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.RDSSecurityGroups.html)
