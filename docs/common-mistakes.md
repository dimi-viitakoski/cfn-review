# Common mistakes and which tool finds them

What often goes wrong with each AWS service, and which tool notices it. The list comes from AWS troubleshooting pages
and the controls of AWS Security Hub. It also shows what nobody checks yet, which can be an idea for a new rule. Not
every rule is on this list. For those, see [All rules](rules.md).

What the last column can say:

- a rule of this tool, or `cfn-lint` or `checkov`, finds it
- **open**: nothing finds it yet, so it's a candidate for a rule
- *not visible*: a template can't show it

## Compute and network

| EC2 and VPC | Found by |
|---|---|
| Database port or all traffic open to the internet | SEC-001, SEC-002, cloudformation-validate W2508 |
| SSH or RDP open to the internet | checkov |
| Server in a private subnet can't download what it needs | REL-009 |
| Everything in one zone; one NAT gateway for several zones | REL-001, REL-002 |
| NAT gateway in a private subnet, so it has no internet access itself | COST-005 |
| Subnet in use without a route table association | open |
| Two routes to the same place in one route table | open |
| Interface endpoint whose security group lets nobody in on 443 | open |
| Gateway endpoint without the route tables that need it | COST-001 in part, open |
| Network ACL that lets requests in but not the answers out | open |
| Security group rule for a port that nothing listens on | *not visible* |
| Subnets that overlap or don't fit in the VPC | cfn-lint E3059, E3060 |
| Volume, snapshot or metadata service not protected | checkov |
| Password written into the start-up script | SEC-003, SEC-010 |
| Fixed image ID | OPS-004, cloudformation-validate W9010 |

| Load balancers and Auto Scaling | Found by |
|---|---|
| No HTTPS | SEC-005, checkov |
| Servers don't let the load balancer in; no way in | REL-007, REL-008 |
| Public load balancer in private subnets | REL-008 |
| Load balancer blocks the port it listens on | REL-045 |
| Health checks ignored | REL-003 |
| Nothing makes the group grow; updates don't arrive | PERF-002, OPS-002 |
| Health check on a port that the security group closes | REL-007 |
| Target group that no listener uses, so it gets no traffic | open |
| Grace period shorter than the start-up | *not visible* |
| Certificate for another domain | *not visible* |

| Lambda | Found by |
|---|---|
| Trigger without permission | REL-012 |
| In a public subnet, without internet access | REL-013 |
| In a private subnet without a way out | REL-013 |
| Failed events lost | REL-005 |
| In a VPC, but the role can't create network interfaces | REL-014 |
| Queue or stream as a source, but the role can't read it | REL-014 |
| Writes its result to the bucket that starts it: an endless loop | REL-026 |
| Queue visibility timeout shorter than the function | cfn-lint E3505, REL-028 across stacks |
| Runtime at its end of life | cfn-lint W2531, checkov |
| Function URL without a login | checkov |
| Behind API Gateway with a timeout above 29 seconds | REL-029 |
| Cold starts, too little memory | *not visible* |

| ECS and EKS | Found by |
|---|---|
| Task can't fetch its image: no way out | REL-010 |
| Task can't fetch its image: no permission | REL-014 |
| Task may not read its secret | REL-014 |
| Failed deployment that doesn't stop | OPS-003 |
| Deployment may stop all tasks | REL-023 |
| Container port differs from the port of the service | cfn-lint E3049 in part, open |
| Only one task | REL-030 when it scales down to one, otherwise open |
| Task size that doesn't exist | cfn-lint E3047 |
| Container without a log configuration | OPS-014 |
| EKS nodes can't join: role without the three policies | open |
| EKS API open to everyone | SEC-031 |
| EKS writes no audit log | OPS-011 |

## Storage and data

| S3 | Found by |
|---|---|
| Open to everyone | SEC-007, checkov |
| Policy names another bucket | REL-017 |
| Lifecycle rule deletes files that are still needed | REL-024, only for a website |
| Grows forever | COST-003 |
| Policy for objects without `/*`, or for the bucket with it | cfn-lint I3510, REL-044 for the policies of a role |
| Notification before the permission exists | REL-011 |
| Not deleted with the stack, because it isn't empty | *not visible* |

| RDS | Found by |
|---|---|
| Public subnet, public address | SEC-006, checkov |
| One zone, no encryption | checkov |
| Backups turned off | REL-021 |
| Backup plan that looks for a tag nothing has | REL-041 |
| Deleted with the stack, without a snapshot | cfn-lint I3011, REL-031 |
| The application isn't allowed in by the security group | REL-040 |
| Storage full, without `MaxAllocatedStorage` | open |
| Old storage type | PERF-001 |
| Password in the template | SEC-003, cfn-lint W2501 |
| Read replica that nothing uses, slow queries | *not visible* |

| DynamoDB | Found by |
|---|---|
| Fixed capacity without scaling | PERF-002 in part, open |
| No point-in-time recovery | checkov |
| The role may read the table but not its index | open |
| Encrypted with your own key that the role can't use | REL-015 |
| Uneven keys, full scans | *not visible* |

| ElastiCache and EFS | Found by |
|---|---|
| Cache with one node, or failover off | REL-022, one node |
| No encryption | checkov |
| EFS without a mount target in every zone that uses it | open |
| Mount target that doesn't let the servers in on 2049 | REL-040 |
| EFS files never move to cheaper storage | open |

| Kinesis, Firehose and Glue | Found by |
|---|---|
| Firehose role can't write to its bucket | REL-014 |
| Fixed number of shards | open, a matter of opinion |
| Firehose without error logging | open |
| Crawler role can't read its bucket | REL-014 |
| Job that nothing starts | REL-025 |
| Job runs before the crawler is ready | open |

## Connecting services

| SQS, SNS and EventBridge | Found by |
|---|---|
| Policy names another topic, queue or rule | REL-017 |
| No policy at all, so nothing arrives | REL-016 |
| Function reads the dead-letter queue | REL-018 |
| Dead-letter queue that nothing uses, or none | REL-019 |
| Encrypted queue whose key the sender can't use | REL-016 |
| Open to everyone or to a whole service | SEC-007, SEC-004 |
| Rule on a schedule that is far too frequent | open, a matter of opinion |
| Event pattern that never matches | *not visible*, mostly |
| Failed targets without a dead-letter queue | REL-005 in part, open |

| API Gateway and Cognito | Found by |
|---|---|
| Deployment before its methods; methods missing from it | REL-011 |
| API key required, but none exists | REL-020 |
| User pool that no API uses | SEC-009 |
| No permission to call the function | REL-012 |
| No login | checkov |
| No second factor | SEC-027 |
| Weak password rules | SEC-035, for the length |
| Route that calls the wrong function | *not visible* |

| Step Functions | Found by |
|---|---|
| Role can't call its functions | REL-014 |
| Task without a timeout or without retries | open |
| Mistake in the definition | cfn-lint E3601 |

| CloudFront and Route 53 | Found by |
|---|---|
| Not allowed to read the bucket | REL-016 |
| Certificate from another region than us-east-1 | open |
| Plain HTTP to visitors | checkov |
| Plain HTTP to the origin | SEC-037 |
| No caching at all for a website | PERF-004 |
| Default page missing | open |
| Record for another zone, loop | cfn-lint E3041 |
| DNS record that points to an id or an ARN | REL-042 |

## Security and monitoring

| IAM | Found by |
|---|---|
| Everything allowed | SEC-008 behind an open door, checkov |
| Role can't do its job | REL-014 |
| Access key made by the template | SEC-011 |
| Role that the service itself can't assume | REL-014 |
| User with rights of its own | checkov |
| Role that another account may assume, without a condition | open |

| KMS and Secrets Manager | Found by |
|---|---|
| Key that everyone may use | checkov |
| Key that nobody can manage any more | REL-027 |
| No rotation of the key | checkov |
| No rotation of the secret | open, a matter of opinion |

| CloudWatch, CloudTrail and Config | Found by |
|---|---|
| No alarm | OPS-001 |
| Alarm without a notification | OPS-005 |
| Alarm on something that doesn't exist | OPS-010 |
| Logs kept forever | COST-002, checkov |
| Trail or Config can't write to its bucket | REL-014, REL-016 |
| Trail in one region, without validation | checkov |
| Recorder without a delivery channel | open |

## Performance

A template can't show most causes of a slow application, such as slow queries and cold starts. It does show these five:

| Performance | Found by |
|---|---|
| Database, cache or table that can't grow while the servers in front of it can | open |
| Provisioned capacity without scaling (DynamoDB, Kinesis) | PERF-002 in part, open |
| CloudFront distribution that caches nothing | PERF-004 |
| API Gateway that gives up after 29 seconds while the function may run longer | REL-029 |
| Functions, servers and their database in different zones, when there's only one of each | open |
