# Review of weak-template.yaml

**Not ready**, counting only the checks in this tool · 2 critical · 1 medium · 1 low\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 1 medium, 1 low |
| Security | 2 critical |
| Reliability | nothing found |
| Performance Efficiency | nothing found |
| Cost Optimization | nothing found |
| Sustainability | nothing found |

## Fix these first

1. **Database or file port open to the internet** (critical, SEC-001): WebSg
2. **Secret in the template** (critical, SEC-003): DbPassword
3. **No alarm when something breaks** (medium, OPS-001): Db

## Critical

### SEC-001 Database or file port open to the internet
**WebSg**, line 22

- Line 22: port 3306 accepts traffic from 0.0.0.0/0
- Line 61: Db uses this security group
- Line 60: Db is publicly accessible

**Why it matters:** Anyone on the internet can try to log in to anything that uses this security group and has a public address. Then a single weak or leaked password is enough to reach the data. Shared files often ask for no password at all.

**Fix:** Allow only the security group of the application that needs it. CloudFormation removes the old rule before it adds the new one, so connections may be interrupted briefly, and anything that connects from elsewhere stops working.

    SecurityGroupIngress:
      - IpProtocol: tcp
        FromPort: 3306
        ToPort: 3306
        SourceSecurityGroupId: !GetAtt AppSecurityGroup.GroupId

[AWS documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-19)

### SEC-003 Secret in the template
**DbPassword**, line 6

- Line 6: the default of parameter DbPassword is a secret in plain text

**Why it matters:** Everyone who can read this file, its Git history or the stack can use the secret. Deleting it from the file later doesn't take it back.

**Fix:** Change the secret first, because you must treat it as leaked. Then keep the new one in AWS Secrets Manager and refer to it from the template. GenerateSecretString creates one that nobody has seen. A Lambda function should read the secret while it runs instead of getting it in a variable, and a container gets it through Secrets instead of Environment. NoEcho hides a value in the console, but not in this file. Each secret in Secrets Manager has a small monthly price.

    MasterUsername: "{{resolve:secretsmanager:example/database:SecretString:username}}"
    MasterUserPassword: "{{resolve:secretsmanager:example/database:SecretString:password}}"

[AWS documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/security-best-practices.html#creds)

## Medium

### OPS-001 No alarm when something breaks
**Db**, line 52

- Line 52: no alarm in this template would report a problem with Db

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

### OPS-004 Fixed image ID
**Typo**, line 65

- Line 65: Typo always starts from the same image, written here

**Why it matters:** An image ID exists in one region only, so this template fails everywhere else. New servers also keep starting from the same old image, without later security updates.

**Fix:** Let AWS look up the newest image, as below, or make the ID a parameter when you build images yourself. A new image replaces a server made with AWS::EC2::Instance, and everything on its root disk is lost.

    ImageId: "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"

[AWS documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/finding-an-ami.html)
