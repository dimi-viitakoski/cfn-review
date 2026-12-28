# Review of weak-server.yaml

**Ready**, counting only the checks in this tool · 3 low\
Scenario: default parameters

| Pillar | Result |
|---|---|
| Operational Excellence | nothing found |
| Security | nothing found |
| Reliability | 1 low |
| Performance Efficiency | 1 low |
| Cost Optimization | 1 low |
| Sustainability | nothing found |

## Low

### COST-004 Unused Elastic IP address
**OldAddress**, line 24

- Line 24: nothing in this template uses OldAddress

**Why it matters:** AWS charges for every public IPv4 address by the hour, even when nothing uses it.

**Fix:** Remove the address, or attach it to what needs it. A removed address goes back to AWS and you normally can't get the same one again, so check first that no DNS record or firewall outside AWS still uses it.

    Attachment:
      Type: AWS::EC2::EIPAssociation
      Properties:
        AllocationId: !GetAtt Address.AllocationId
        InstanceId: !Ref Server

[AWS documentation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/elastic-ip-addresses-eip.html)

### PERF-001 Previous-generation storage type
**Server**, line 23

- Line 23: Server uses gp2; gp3 is newer

**Why it matters:** The older type gives less for your money. gp3 costs about 20% less per GiB than gp2 as an EC2 disk. It is also fast at any size, while a small gp2 disk gets slow once its burst is used up.

**Fix:** Choose the newer type. You can change a separate volume while it is in use. If the disk is written inside an EC2 instance, the change replaces the instance and what is on it. A database stays available, except for a short downtime when it leaves the oldest type, standard. Compare the speed first if the disk is very large.

    VolumeType: gp3

[AWS documentation](https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html)

### REL-006 Fixed name on a resource that may be replaced
**ServerSg**, line 10

- Line 10: ServerSg has a fixed name
- Line 7: changing its description replaces it

**Why it matters:** CloudFormation creates the new resource before it deletes the old one, and two can't have the same name. So one day an ordinary change fails, and the stack rolls back.

**Fix:** In a new stack, leave the name out: CloudFormation makes a unique one, and a Name tag keeps it readable. In a running stack, don't just remove it, because that replaces the resource too, and a new database starts empty. Give it a new name on the day it must be replaced.

    AppSecurityGroup:
      Type: AWS::EC2::SecurityGroup
      Properties:
        GroupDescription: Lets the load balancer in
        Tags:
          - {Key: Name, Value: example-app}

[AWS documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-name.html)
