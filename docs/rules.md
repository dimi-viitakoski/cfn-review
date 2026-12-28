# All rules

The rules are sorted by the six pillars of the AWS Well-Architected Framework. To see why a rule matters and how to fix
what it finds, ask for it by name:

```bash
./cfn-review --explain REL-016
```

- [Security](#security)
- [Reliability](#reliability)
- [Operational Excellence](#operational-excellence)
- [Performance Efficiency](#performance-efficiency)
- [Cost Optimization](#cost-optimization)
- [Sustainability](#sustainability)
- [Learner Lab](#learner-lab): 6, only with `--profile learner-lab`
- [Supported resource types](#supported-resource-types)

## Security

| Rule | Finds |
|---|---|
| `SEC-001` | Database or file port open to the internet |
| `SEC-002` | All traffic open to the internet |
| `SEC-003` | Secret in the template |
| `SEC-004` | Service permission without a source restriction |
| `SEC-005` | Internet-facing load balancer without HTTPS |
| `SEC-006` | Database in a public subnet |
| `SEC-007` | Resource policy open to everyone |
| `SEC-008` | Server or function with administrator rights |
| `SEC-009` | User pool that the API doesn't use |
| `SEC-010` | Password in a start-up script |
| `SEC-011` | Access key made by the template |
| `SEC-012` | Role that too many GitHub workflows may use |
| `SEC-013` | IoT device with full permissions |
| `SEC-014` | Web firewall (WAF) that blocks nothing |
| `SEC-015` | Database open to the whole network |
| `SEC-016` | Application that uses the database master user |
| `SEC-017` | API without authorization |
| `SEC-018` | Container in privileged mode |
| `SEC-019` | Container with access to all processes on its host |
| `SEC-020` | Notebook with direct internet access |
| `SEC-021` | Notebook with root access for all users |
| `SEC-022` | Transit gateway that accepts attachments automatically |
| `SEC-023` | Network firewall that passes all traffic |
| `SEC-024` | Search domain without encryption at rest |
| `SEC-025` | Search domain without node-to-node encryption |
| `SEC-026` | Database proxy that accepts unencrypted connections |
| `SEC-027` | User pool without multi-factor authentication (MFA) |
| `SEC-028` | File transfer without encryption |
| `SEC-029` | API protected only by an API key |
| `SEC-030` | Publicly accessible data warehouse |
| `SEC-031` | EKS cluster API open to the internet |
| `SEC-032` | Data warehouse without enhanced VPC routing |
| `SEC-033` | Automatic updates turned off |
| `SEC-034` | Disk with encryption turned off |
| `SEC-035` | Password policy that allows short passwords |
| `SEC-036` | Servers reachable without the load balancer |
| `SEC-037` | CloudFront with an unencrypted origin connection |

## Reliability

| Rule | Finds |
|---|---|
| `REL-001` | Everything in one Availability Zone |
| `REL-002` | One NAT gateway for several Availability Zones |
| `REL-003` | Auto Scaling group ignores the load balancer's health checks |
| `REL-005` | Lambda function that loses failed events |
| `REL-006` | Fixed name on a resource that may be replaced |
| `REL-007` | Load balancer can't reach its servers |
| `REL-008` | Internet-facing load balancer without an internet route |
| `REL-009` | Server can't download what it needs |
| `REL-010` | Container that can't fetch its image |
| `REL-011` | Created in the wrong order |
| `REL-012` | Trigger that isn't allowed to call its function |
| `REL-013` | Lambda function without access outside its VPC |
| `REL-014` | Role without the permissions its service needs |
| `REL-015` | Role without access to the encryption key |
| `REL-016` | AWS service without permission to deliver |
| `REL-017` | Policy about the wrong resource |
| `REL-018` | Function that reads only the dead-letter queue |
| `REL-019` | Queue without a dead-letter queue |
| `REL-020` | Required API key without a usage plan |
| `REL-021` | Database without backups |
| `REL-022` | Cache with a single node |
| `REL-023` | Deployment that may stop every container |
| `REL-024` | Lifecycle rule that deletes a live website |
| `REL-025` | Glue job that never starts |
| `REL-026` | Function that triggers itself |
| `REL-027` | Encryption key without an administrator |
| `REL-028` | Queue settings that don't match the function |
| `REL-029` | Function timeout longer than the API timeout |
| `REL-030` | Scaling down to a single container |
| `REL-031` | Database that is deleted with the stack |
| `REL-032` | Time to live (TTL) that never deletes anything |
| `REL-033` | Target group with the wrong target type |
| `REL-034` | Health check that accepts errors |
| `REL-035` | CloudFront with the website endpoint of a private bucket |
| `REL-036` | Glue table with the wrong folder structure |
| `REL-037` | Archived files that a table still reads |
| `REL-038` | IoT messages stored without line breaks |
| `REL-039` | Application without permission for a resource it uses |
| `REL-040` | Security groups that block a needed connection |
| `REL-041` | Backup plan that selects no resources |
| `REL-042` | DNS record with an invalid target |
| `REL-043` | Model endpoint with a single instance |
| `REL-044` | Permission that mixes up a bucket and its objects |
| `REL-045` | Load balancer blocked by its own security group |
| `REL-046` | Variable that mixes up ARN, URL and name |
| `REL-047` | CloudFront domain without a certificate |
| `REL-048` | CloudFront without access to its private bucket |
| `REL-049` | Nested stack that doesn't fit its parent |

## Operational Excellence

| Rule | Finds |
|---|---|
| `OPS-001` | No alarm when something breaks |
| `OPS-002` | Stack updates don't reach running servers |
| `OPS-003` | Failed container deployment that doesn't stop |
| `OPS-004` | Fixed image ID |
| `OPS-005` | Alarm without a notification |
| `OPS-006` | Alarm that triggers too late or never |
| `OPS-007` | Log alarm that can never trigger |
| `OPS-008` | Resource created but not connected |
| `OPS-009` | Config rule for types that aren't recorded |
| `OPS-010` | Alarm with the wrong resource name |
| `OPS-011` | EKS cluster without audit logs |
| `OPS-012` | Data migration task without logs |
| `OPS-013` | Express workflow without logs |
| `OPS-014` | Container without a log configuration |

## Performance Efficiency

| Rule | Finds |
|---|---|
| `PERF-001` | Previous-generation storage type |
| `PERF-002` | Scaling limits without a scaling policy |
| `PERF-003` | Index with less write capacity than its table |
| `PERF-004` | CloudFront with caching turned off |
| `PERF-005` | One partition key for everything |

## Cost Optimization

| Rule | Finds |
|---|---|
| `COST-001` | NAT gateway without free endpoints for S3 or DynamoDB |
| `COST-002` | Lambda logs kept forever |
| `COST-003` | Versioned bucket that keeps old versions forever |
| `COST-004` | Unused Elastic IP address |
| `COST-005` | NAT gateway that provides no internet access |
| `COST-006` | Stream without a consumer |

## Sustainability

| Rule | Finds |
|---|---|
| `SUS-001` | Lambda function that could run on arm64 |

## Learner Lab

| Rule | Finds |
|---|---|
| `LAB-001` | IAM resource that a Learner Lab can't create |
| `LAB-002` | Size that a Learner Lab doesn't allow |
| `LAB-003` | Disk that a Learner Lab doesn't allow |
| `LAB-004` | More servers than a Learner Lab allows |
| `LAB-005` | Feature that a Learner Lab refuses |
| `LAB-006` | Resource that costs money after the lab session |

These limits come from the lab's own guide of 2025-06-24, which has no official public page. They can
change, and an instructor may have set others. If yours differ, accept the finding with an exception.

<!-- tools/regen.py writes the rest of this page -->

## Supported resource types

111 rules look at 153 types of resources. A type that isn't listed here has no rules: check it yourself, or write a rule for it. A review names such types under "Types without rules".

The number after a type says how many rules look at it, at least. With a 1 or 2, the tool finds only one or two kinds of mistakes there. A type without a number, such as a route table, only helps the tool to understand the others. To see which rules they are, use `--coverage --format json`.

### Services the rules are made for

| Service | Types with rules |
|---|---|
| API Gateway | `ApiGateway::Account` (3), `ApiGateway::ApiKey` (1), `ApiGateway::Authorizer` (2), `ApiGateway::Deployment` (1), `ApiGateway::Method` (8), `ApiGateway::RestApi` (2), `ApiGateway::UsagePlan` (1), `ApiGateway::UsagePlanKey` (1), `ApiGatewayV2::Api` (2), `ApiGatewayV2::Authorizer` (2), `ApiGatewayV2::Integration` (4), `ApiGatewayV2::Route` (2) |
| Auto Scaling | `ApplicationAutoScaling::ScalableTarget` (3), `ApplicationAutoScaling::ScalingPolicy` (1), `AutoScaling::AutoScalingGroup` (8), `AutoScaling::LaunchConfiguration` (5), `AutoScaling::LifecycleHook` (3), `AutoScaling::ScalingPolicy` (1), `AutoScaling::ScheduledAction` (1), `AutoScalingPlans::ScalingPlan` (1) |
| Backup | `Backup::BackupSelection` (4), `Backup::BackupVault` (1) |
| Batch | `Batch::ComputeEnvironment` (3), `Batch::JobDefinition` (5), `Batch::JobQueue` (3) |
| CloudFront | `CloudFront::CachePolicy` (1), `CloudFront::Distribution` (9), `CloudFront::Function` (1), `CloudFront::OriginAccessControl` (1), `CloudFront::OriginRequestPolicy` (1), `CloudFront::ResponseHeadersPolicy` (1) |
| CloudWatch | `CloudWatch::Alarm` (8), `CloudWatch::CompositeAlarm` (2), `CloudWatch::Dashboard` (1), `Logs::LogGroup` (5), `Logs::MetricFilter` (1), `Logs::ResourcePolicy` (1), `Logs::SubscriptionFilter` (5) |
| CodeBuild and CodePipeline | `CodeBuild::Project` (4), `CodePipeline::Pipeline` (3) |
| Cognito | `Cognito::UserPool` (5) |
| Config | `Config::ConfigRule` (2), `Config::ConfigurationRecorder` (4), `Config::DeliveryChannel` (3) |
| DynamoDB | `DynamoDB::GlobalTable` (2), `DynamoDB::Table` (13) |
| EC2 and VPC | `EC2::EC2Fleet` (1), `EC2::EIP` (2), `EC2::EIPAssociation`, `EC2::FlowLog` (3), `EC2::Instance` (13), `EC2::InternetGateway`, `EC2::LaunchTemplate` (8), `EC2::NatGateway` (5), `EC2::NetworkInterface` (1), `EC2::Route` (2), `EC2::RouteTable`, `EC2::SecurityGroup` (8), `EC2::SecurityGroupEgress` (4), `EC2::SecurityGroupIngress` (2), `EC2::SpotFleet` (1), `EC2::Subnet`, `EC2::SubnetNetworkAclAssociation` (1), `EC2::SubnetRouteTableAssociation` (1), `EC2::TransitGateway` (1), `EC2::VPC` (2), `EC2::VPCEndpoint` (3), `EC2::VPCGatewayAttachment` (1), `EC2::VPNConnection` (1), `EC2::VPNGateway`, `EC2::Volume` (6) |
| ECS | `ECS::CapacityProvider` (1), `ECS::Cluster` (1), `ECS::Service` (14), `ECS::TaskDefinition` (10) |
| EFS | `EFS::AccessPoint` (3), `EFS::FileSystem` (7), `EFS::MountTarget` (3) |
| EKS | `EKS::Cluster` (5), `EKS::Nodegroup` (3) |
| ElastiCache | `ElastiCache::CacheCluster` (5), `ElastiCache::ReplicationGroup` (7) |
| Elastic Beanstalk | `ElasticBeanstalk::Environment` (5) |
| EventBridge | `Events::EventBus` (6), `Events::EventBusPolicy` (1), `Events::Rule` (8), `Pipes::Pipe` (3), `Scheduler::Schedule` (3) |
| Glue | `Glue::Crawler` (3), `Glue::Job` (4), `Glue::Table`, `Glue::Trigger` (1) |
| IAM | `IAM::AccessKey` (1), `IAM::Group` (1), `IAM::InstanceProfile`, `IAM::ManagedPolicy`, `IAM::Policy` (2), `IAM::Role` (7), `IAM::RolePolicy` (1), `IAM::User` (1) |
| Kinesis and Firehose | `Kinesis::ResourcePolicy` (2), `Kinesis::Stream` (9), `KinesisFirehose::DeliveryStream` (8) |
| KMS and Secrets Manager | `KMS::Alias`, `KMS::Key` (1), `SecretsManager::ResourcePolicy` (1), `SecretsManager::RotationSchedule` (1), `SecretsManager::Secret` (7) |
| Lambda | `Lambda::Alias`, `Lambda::EventInvokeConfig` (5), `Lambda::EventSourceMapping` (8), `Lambda::Function` (20), `Lambda::LayerVersion`, `Lambda::Permission` (4), `Lambda::ResourcePolicy` (1), `Lambda::Url` (1), `Lambda::Version` |
| Load balancers | `ElasticLoadBalancing::LoadBalancer` (4), `ElasticLoadBalancingV2::Listener` (3), `ElasticLoadBalancingV2::ListenerRule` (2), `ElasticLoadBalancingV2::LoadBalancer` (7), `ElasticLoadBalancingV2::TargetGroup` (6) |
| OpenSearch | `Elasticsearch::Domain` (2), `OpenSearchService::Domain` (11) |
| RDS | `RDS::DBCluster` (16), `RDS::DBInstance` (24), `RDS::DBProxy` (7), `RDS::DBProxyTargetGroup` (3), `RDS::DBSubnetGroup` (2) |
| Route 53 | `Route53::HostedZone` (1), `Route53::RecordSet` (1), `Route53::RecordSetGroup` (1) |
| S3 | `S3::AccessPoint` (1), `S3::Bucket` (19), `S3::BucketPolicy` (3) |
| SQS and SNS | `SNS::Subscription` (6), `SNS::Topic` (10), `SNS::TopicInlinePolicy`, `SNS::TopicPolicy` (2), `SQS::Queue` (13), `SQS::QueueInlinePolicy`, `SQS::QueuePolicy` (4) |
| Step Functions | `StepFunctions::StateMachine` (7) |
| Transfer | `Transfer::Server` (5), `Transfer::User` (3) |

### Other services, covered only in part

`AppSync::DataSource` (3), `AppSync::GraphQLApi` (1), `Budgets::Budget` (1), `CloudFormation::CustomResource` (1), `CloudFormation::Macro` (1), `CloudTrail::Trail` (6), `CodeDeploy::DeploymentGroup` (3), `DMS::ReplicationInstance` (1), `DMS::ReplicationTask` (1), `DocDB::DBCluster` (4), `ECR::Repository` (3), `GlobalAccelerator::Accelerator` (1), `IoT::Policy` (1), `IoT::TopicRule` (7), `Neptune::DBCluster` (4), `NetworkFirewall::FirewallPolicy` (1), `Redshift::Cluster` (8), `RedshiftServerless::Workgroup` (1), `SSM::Parameter` (3), `SageMaker::EndpointConfig` (1), `SageMaker::NotebookInstance` (5), `WAFv2::WebACL` (2)

### For every type

- `SEC-003` Secret in the template
