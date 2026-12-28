# Review of weak-app.yaml

**Not ready**, counting only the checks in this tool · 1 high · 5 medium · 2 could not be checked\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 2 medium |
| Security | 1 high, 1 medium |
| Reliability | 1 medium, 2 not checked |
| Performance Efficiency | 1 medium |
| Cost Optimization | nothing found |
| Sustainability | nothing found |

## Fix these first

1. **Internet-facing load balancer without HTTPS** (high, SEC-005): Listener
2. **No alarm when something breaks** (medium, OPS-001): Web
3. **Stack updates don't reach running servers** (medium, OPS-002): Web

## High

### SEC-005 Internet-facing load balancer without HTTPS
**Listener**, line 24

- Line 16: Balancer is open to the internet
- Line 28: Listener accepts plain HTTP
- Line 30: Listener answers without switching to HTTPS

**Why it matters:** Plain HTTP isn't encrypted. Anyone on the way between a visitor and the load balancer can read passwords and session cookies, or change the page.

**Fix:** Add an HTTPS listener with a certificate, and let the HTTP listener only redirect to it. Public certificates from AWS Certificate Manager are free, but need a domain name you control. The security group must also allow port 443. Clients that can't follow a redirect stop working.

    DefaultActions:
      - Type: redirect
        RedirectConfig:
          Protocol: HTTPS
          Port: "443"
          StatusCode: HTTP_301

[AWS documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-1)

## Medium

### OPS-001 No alarm when something breaks
**Web**, line 33

- Line 33: no alarm in this template would report a problem with Web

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

### OPS-002 Stack updates don't reach running servers
**Web**, line 33

- Line 33: Web has no update policy that replaces running servers

**Why it matters:** After an update the stack says it's done, but the servers that already run keep their old setup. Only new ones get the change, so a security fix may be missing for weeks and the servers differ from each other.

**Fix:** Add an update policy, so CloudFormation replaces the servers a few at a time. Each update then takes longer, and what is stored only on a server is lost. Keep MinInstancesInService below the maximum size of the group. If something else replaces the servers, accept this finding with an exception.

    UpdatePolicy:
      AutoScalingRollingUpdate:
        MinInstancesInService: 1
        MaxBatchSize: 1

[AWS documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-autoscaling-autoscalinggroup.html)

### PERF-002 Scaling limits without a scaling policy
**Web**, line 37

- Line 37: Web may have 2 to 6 instances
- Line 33: nothing in this template scales Web

**Why it matters:** The number of servers or containers stays the same however busy they get. When many visitors come at once, the application becomes slow, although it is allowed to grow.

**Fix:** Add a scaling policy, for example one that keeps the average CPU use near a target. More servers or containers cost more, up to the maximum. If they are scaled from outside this template, or the extra room is only for updates, accept the finding with an exception.

    KeepCpuNearTarget:
      Type: AWS::AutoScaling::ScalingPolicy
      Properties:
        AutoScalingGroupName: !Ref AppServers
        PolicyType: TargetTrackingScaling
        TargetTrackingConfiguration:
          PredefinedMetricSpecification:
            PredefinedMetricType: ASGAverageCPUUtilization
          TargetValue: 50

[AWS documentation](https://docs.aws.amazon.com/autoscaling/ec2/userguide/asg-capacity-limits.html)

### REL-003 Auto Scaling group ignores the load balancer's health checks
**Web**, line 33

- Line 39: Web is connected to a load balancer
- Line 33: HealthCheckType is not set, so only EC2's own checks count

**Why it matters:** If the application on an instance crashes while the machine keeps running, Auto Scaling sees nothing wrong. The load balancer stops using that instance, but nobody replaces it, so the others carry its load.

**Fix:** Set the health check type to ELB. Give new instances a grace period long enough to start, or they are replaced before they are ready, again and again. First check that the load balancer sees the instances as healthy, because Auto Scaling replaces those that aren't.

    HealthCheckType: ELB
    HealthCheckGracePeriod: 300

[AWS documentation](https://docs.aws.amazon.com/autoscaling/ec2/userguide/health-checks-overview.html)

### SEC-002 All traffic open to the internet
**WebSg**, line 14

- Line 14: every port accepts traffic from 0.0.0.0/0
- Line 16: only Balancer uses this security group, and it answers only on its listeners

**Why it matters:** Anyone on the internet can try every service on a machine that uses this security group and has a public address, even the ones nobody meant to publish, such as remote login or a database.

**Fix:** Open only the ports that visitors need, usually 443. CloudFormation removes the old rule before it adds the new one, so connections may be interrupted briefly, and anything that uses another port stops working.

    SecurityGroupIngress:
      - IpProtocol: tcp
        FromPort: 443
        ToPort: 443
        CidrIp: 0.0.0.0/0

[AWS documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-18)

## Could not check

- **REL-008** on Balancer, line 19: parameter 'SubnetB' has no default
- **REL-001** on Web, line 38: parameter 'SubnetA' has no default
