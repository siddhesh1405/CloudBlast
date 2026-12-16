# CloudBlast supported AWS coverage

CloudBlast reads selected AWS regions and reports only the resource types and
checks listed here. This is a bounded scope, not an inventory of every AWS
service. Configuration relationships are evidence for review; they do not prove
runtime use, network reachability, causation, or customer impact.

## Standard scan

| Resource group | Read-only checks and findings | Main read permissions |
|---|---|---|
| VPC networking | Reads VPCs, subnets, route tables, route targets, network interfaces, and security groups/rules. Detects blackhole routes, missing effective route tables, missing active internet default routes, and exhausted subnet IPv4 addresses. Maps observed network associations and labels derived main-route-table use. | `ec2:DescribeVpcs`, `ec2:DescribeVpcAttribute`, `ec2:DescribeSubnets`, `ec2:DescribeRouteTables`, `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules`, `ec2:DescribeNetworkInterfaces` |
| EC2 | Reads instances and status checks. Detects stopped, transitioning, unknown, failed, or unavailable instance/system status. | `ec2:DescribeInstances`, `ec2:DescribeInstanceStatus` |
| EBS | Reads volume state, size, type, encryption metadata, and attachment links to EC2. Detects an explicit unencrypted state. | `ec2:DescribeVolumes` |
| Security groups | Evaluates IPv4 and IPv6 ingress for world-open all-traffic, SSH, RDP, and other public inbound ports. Findings require manual review. | `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules` |
| S3 | Lists buckets and reads bucket region, versioning, policy public status, ACL, public-access block, encryption, and notification configuration. Detects public policy/ACL, missing or disabled public-access blocks, missing default encryption, and disabled versioning. | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketVersioning`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketPublicAccessBlock`, `s3:GetEncryptionConfiguration`, `s3:GetBucketNotification` |
| Lambda | Reads safe function configuration, VPC/security-group/subnet references, execution-role reference, and event-source mappings. Detects a reported failed function or update state. Optional operator thresholds can flag errors or throttles. | `lambda:ListFunctions`, `lambda:ListEventSourceMappings`; `cloudwatch:GetMetricStatistics` for metrics |
| ELBv2 | Reads load balancers, listeners, target groups, registered targets, and point-in-time target health. Detects AWS-reported unhealthy targets. | `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeListeners`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth` |
| Monitoring | Reads configured EC2/EBS/Lambda and S3 CloudWatch metrics. Thresholds for S3 daily size/object count and Lambda errors/throttles are operator-supplied; unset values do not create alerts. | `cloudwatch:GetMetricStatistics`; `ec2:DescribeVpcAttribute` for VPC metric availability |

Bucket discovery is account-wide and paginated once. CloudBlast reads each
bucket's configuration in that bucket's AWS region, and includes its regional
configuration in results only when that region was selected. A bucket outside
the selected regions is listed separately and is not reported as fully
assessed.

## Optional evidence

| Optional source | What it adds | How to select it |
|---|---|---|
| IAM inventory | Users, groups, roles, local policy metadata, group membership, and policy attachments. It does not retrieve policies or calculate effective permissions. | `--include-iam-inventory` |
| EC2 instance-profile roles | Instance-profile membership and role link for discovered instances. | `--include-iam-instance-profiles` |
| AWS Config and CloudTrail | Existing recorder status/history and a bounded recent management-event window. CloudBlast does not enable either service. | `--include-audit-evidence` |
| S3 request metrics | Reads existing request-metric configurations and available metrics. It does not create metric filters. | `--include-s3-request-metrics` |
| EBS, Lambda, ELBv2, S3 notifications | These selected service extensions are included by default. `--basic-scope-only` skips them. | Default; or `--basic-scope-only` to omit |

Optional permission details:

- IAM inventory: `iam:ListUsers`, `iam:ListGroups`, `iam:ListRoles`,
  `iam:ListPolicies`, `iam:ListGroupsForUser`, `iam:ListAttachedUserPolicies`,
  `iam:ListAttachedGroupPolicies`, `iam:ListAttachedRolePolicies`,
  `iam:ListUserPolicies`, `iam:ListGroupPolicies`, and `iam:ListRolePolicies`.
- EC2 instance-profile role membership: `iam:GetInstanceProfile`.
- AWS Config and CloudTrail: `config:DescribeConfigurationRecorderStatus`,
  `config:GetResourceConfigHistory`, and `cloudtrail:LookupEvents`.
- S3 request metrics: `s3:GetMetricsConfiguration` and
  `cloudwatch:GetMetricStatistics`.

Optional evidence that was not selected is marked **Not requested** in the
Overview coverage panel. A selected collector that is denied or fails is
marked incomplete and recorded under collection errors. An empty successful
collection is distinct from a failed or skipped operation. “No findings” is
meaningful only for the resources and checks whose collection completed.

## Scan another AWS account

Use the standard AWS credential chain with an identity authorized to read the
permissions above. Select the profile and regions explicitly; do not put access
keys in commands, reports, or source files.

```sh
cd discovery
python3 run_live_pipeline.py --profile examiner-readonly \
  --regions eu-north-1 us-east-1 \
  --output monitoring/reports/examiner-account.json
```

For default, complete supported discovery, do not pass `--basic-scope-only`.
Check top-level and per-region `collection_status`, `scope_coverage`,
`operation_status`, and `collection_errors`. A permission denial means the
affected group was not fully assessed; it must not be interpreted as a clean
result. IAM, audit, and request-metric evidence remain optional and are listed
as such in the dashboard and saved report.
