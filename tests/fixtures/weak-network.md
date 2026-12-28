# Review of weak-network.yaml

**Not ready**, counting only the checks in this tool · 1 high · 6 medium · 3 low\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | 2 medium, 2 low |
| Security | 1 high |
| Reliability | 3 medium |
| Performance Efficiency | 1 medium |
| Cost Optimization | 1 low |
| Sustainability | nothing found |

## Fix these first

1. **Database in a public subnet** (high, SEC-006): DbSubnets
2. **No alarm when something breaks** (medium, OPS-001): App
3. **Stack updates don't reach running servers** (medium, OPS-002): App

## High

### SEC-006 Database in a public subnet
**DbSubnets**, line 107

- Line 116: Db uses DbSubnets
- Line 107: DbSubnets contains PublicA
- Line 35: PublicA uses route table PublicTable
- Line 34: PublicTable has a route to an internet gateway
- Line 107: DbSubnets contains PublicB
- Line 38: PublicB uses route table PublicTable

**Why it matters:** In a public subnet, only the settings of the database keep the internet out: a public address and an open security group are enough to expose it. A private subnet has no direct route to the internet, so the same mistakes don't expose it.

**Fix:** Use only private subnets in the subnet group, in at least two Availability Zones. Changing the subnet group of an existing database can cause downtime, and anything that connects from outside the VPC loses access.

    SubnetIds:
      - !Ref PrivateSubnetA
      - !Ref PrivateSubnetB

[AWS documentation](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-46)

## Medium

### OPS-001 No alarm when something breaks
**App**, line 91

- Line 91: no alarm in this template would report a problem with App
- Line 108: no alarm in this template would report a problem with Db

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
**App**, line 91

- Line 91: App has no update policy that replaces running servers

**Why it matters:** After an update the stack says it's done, but the servers that already run keep their old setup. Only new ones get the change, so a security fix may be missing for weeks and the servers differ from each other.

**Fix:** Add an update policy, so CloudFormation replaces the servers a few at a time. Each update then takes longer, and what is stored only on a server is lost. Keep MinInstancesInService below the maximum size of the group. If something else replaces the servers, accept this finding with an exception.

    UpdatePolicy:
      AutoScalingRollingUpdate:
        MinInstancesInService: 1
        MaxBatchSize: 1

[AWS documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-autoscaling-autoscalinggroup.html)

### PERF-002 Scaling limits without a scaling policy
**App**, line 95

- Line 95: App may have 2 to 4 instances
- Line 91: nothing in this template scales App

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

### REL-001 Everything in one Availability Zone
**App**, line 96

- Line 96: App: all its subnets are in the same zone

**Why it matters:** If that Availability Zone has a problem, everything in it stops at once. With a second zone, Auto Scaling and ECS can start replacements there, and RDS has a place for a standby.

**Fix:** Add a subnet in another Availability Zone. For an Auto Scaling group this can briefly replace instances, and traffic between zones costs a little.

    VPCZoneIdentifier:
      - !Ref SubnetInFirstZone
      - !Ref SubnetInSecondZone

[AWS documentation](https://docs.aws.amazon.com/autoscaling/ec2/userguide/auto-scaling-benefits.html)

### REL-002 One NAT gateway for several Availability Zones
**Nat**, line 63

- Line 66: Nat is in one Availability Zone
- Line 42: AppA1 reaches the internet through Nat
- Line 48: AppA2 reaches the internet through Nat
- Line 54: AppB reaches the internet through Nat

**Why it matters:** If the zone of the NAT gateway fails, the private subnets in the other zones lose their internet access too, although their own zones still work.

**Fix:** Create a NAT gateway in each zone, and give the private subnets of each zone a route table that uses their own. Each extra NAT gateway adds an hourly charge, and open connections break when the route changes. A regional NAT gateway, which covers several zones by itself, is another way.

    NatInSecondZone:
      Type: AWS::EC2::NatGateway
      Properties:
        SubnetId: !Ref PublicSubnetB
        AllocationId: !GetAtt SecondAddress.AllocationId
    RouteInSecondZone:
      Type: AWS::EC2::Route
      Properties:
        RouteTableId: !Ref PrivateTableB
        DestinationCidrBlock: 0.0.0.0/0
        NatGatewayId: !Ref NatInSecondZone

[AWS documentation](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-basics.html)

### REL-011 Created in the wrong order
**Nat**, line 63

- Line 63: Nat needs InternetLink, but nothing makes it wait
- Line 9: InternetLink is created on its own

**Why it matters:** The deployment can fail one day and work the next. CloudFormation creates resources at the same time unless the template shows that one needs the other, and here it doesn't.

**Fix:** Add DependsOn with the name of the resource it needs. For an API deployment, list every method. This only changes the order; nothing that already runs is replaced.

    RouteToInternet:
      Type: AWS::EC2::Route
      DependsOn: GatewayAttachment
      Properties:
        RouteTableId: !Ref PublicTable
        DestinationCidrBlock: 0.0.0.0/0
        GatewayId: !Ref Gateway

[AWS documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-dependson.html)

## Low

### COST-001 NAT gateway without free endpoints for S3 or DynamoDB
**Nat**, line 63

- Line 100: the template uses S3: Uploads
- Line 63: Vpc has no endpoint for S3

**Why it matters:** A NAT gateway charges for every gigabyte. When private subnets use S3 or DynamoDB, that traffic goes through it too, although a gateway endpoint would carry it at no extra charge.

**Fix:** Add a gateway endpoint for the service and connect it to the route tables of the private subnets. It has no charge of its own.

    S3Endpoint:
      Type: AWS::EC2::VPCEndpoint
      Properties:
        VpcId: !Ref Vpc
        ServiceName: !Sub com.amazonaws.${AWS::Region}.s3
        RouteTableIds:
          - !Ref PrivateTable

[AWS documentation](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)

### OPS-004 Fixed image ID (2 places)
**Template**, line 90

- Line 90: Template always starts from the same image, written here

**Reports**, line 121

- Line 121: Reports always starts from the same image, written here

**Why it matters:** An image ID exists in one region only, so this template fails everywhere else. New servers also keep starting from the same old image, without later security updates.

**Fix:** Let AWS look up the newest image, as below, or make the ID a parameter when you build images yourself. A new image replaces a server made with AWS::EC2::Instance, and everything on its root disk is lost.

    ImageId: "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"

[AWS documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/finding-an-ami.html)
