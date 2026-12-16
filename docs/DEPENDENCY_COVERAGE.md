# Dependency coverage and research boundary

## Collected evidence

`aws_live_discovery.py` uses read-only STS, EC2, S3, and CloudWatch APIs. The
standard inventory covers VPCs, subnets, route tables and configured next hops,
security groups/rules, network interfaces, EC2 instances/status, EBS volumes,
S3 configuration, Lambda configuration, and ELBv2 load-balancer/target-health
configuration. IAM and audit-evidence collectors remain opt-in.
Monitoring coverage is described in `OPERATIONS_AND_SECURITY.md`.

The graph normalizes these relationships:

| Relationship | Evidence source | Evidence meaning and limit |
|---|---|---|
| Subnet → VPC (`belongs_to`) | `DescribeSubnets.VpcId` | Observed configuration membership. |
| SecurityGroup → VPC (`belongs_to`) | `DescribeSecurityGroups.VpcId` | Observed configuration membership. |
| SecurityGroup → SecurityGroup (`ingress_rule_references`) | `DescribeSecurityGroups.IpPermissions.UserIdGroupPairs` | Observed inbound rule reference, including protocol/ports. Informational only and deliberately excluded from impact traversal because it does not prove packet reachability. |
| RouteTable → VPC (`belongs_to`) | `DescribeRouteTables.VpcId` | Observed configuration membership. |
| RouteTable → Subnet (`associated_with`) | Route table subnet association | Explicit observed association. |
| RouteTable → Subnet (`effective_for`) | Main association and no explicit subnet association | Derived; not an explicit association. |
| NetworkInterface → Subnet (`attached_to`) | `DescribeNetworkInterfaces.SubnetId` | Observed configuration association. |
| NetworkInterface → SecurityGroup (`protected_by`) | ENI group references | Observed configuration association. |
| EC2Instance → Subnet (`runs_in`) | `DescribeInstances.SubnetId` | Observed placement configuration. |
| EC2Instance → SecurityGroup (`protected_by`) | `DescribeInstances.SecurityGroups` | Observed configuration association. |
| RouteTable → route target (`routes_to`) | `DescribeRouteTables.Routes` | Observed configured route target and route state; not proof of reachability. |
| EC2Instance → IAMInstanceProfile (`has_instance_profile`) | `DescribeInstances.IamInstanceProfile.Arn` | Observed profile attachment; no permission conclusion. |
| IAMInstanceProfile → IAMRole (`includes_role`) | Optional `GetInstanceProfile.Roles` | Observed membership if the opt-in read succeeds. |
| EC2Instance → EBSVolume (`uses`) | Standard-scan `DescribeVolumes.Attachments` | Observed attachment; it does not prove which files or services use the disk. |
| LambdaFunction → IAMRole (`assumes_role`) | Standard-scan Lambda function configuration `Role` | Configured execution-role reference; it does not establish effective permissions. |
| LambdaFunction → Subnet (`runs_in`) | Standard-scan Lambda `VpcConfig.SubnetIds` | Observed function VPC configuration; it does not prove the function is executing or reachable. |
| LambdaFunction → SecurityGroup (`protected_by`) | Standard-scan Lambda `VpcConfig.SecurityGroupIds` | Observed function VPC configuration; packet reachability is not evaluated. |
| ExternalEventSource → LambdaFunction (`triggers`) | Standard-scan `ListEventSourceMappings` | Configured pull mapping; the external source is marked reference-only and actual invocation is not proven. |
| S3Bucket → LambdaFunction (`triggers`) | Standard-scan `GetBucketNotificationConfiguration.LambdaFunctionConfigurations` | Observed bucket notification target and event/filter configuration. Does not verify the Lambda resource policy, successful invocation, or runtime dependency. |
| LoadBalancer → TargetGroup (`forwards_to`) | Standard-scan ELBv2 target-group association | Observed configuration; traffic is not observed. |
| LoadBalancerListener → TargetGroup (`forwards_to`) | Standard-scan ELBv2 listener default action | Observed default action only; listener rules are not comprehensively evaluated. |
| TargetGroup → target (`registers_target`) | Standard-scan `DescribeTargetHealth` | Registered target and AWS health state at collection time; not proof of end-user impact. |
| IAMUser → IAMGroup (`belongs_to`) | Opt-in `ListGroupsForUser` | Observed membership. |
| IAM principal → IAMPolicy (`policy_attached`) | Opt-in IAM attached-policy listing | Managed policy attachment metadata only; deliberately not used for impact traversal because policy effects are not evaluated. |
| IAM principal → IAMInlinePolicy (`inline_policy_named`) | Opt-in IAM inline-policy name listing | Policy name only; document is not retrieved or evaluated, and the edge is not traversed. |

Referenced security-group IDs are linked only when both groups are in the
discovered inventory; a reference outside that scope remains an incomplete
endpoint warning. Multiple matching ingress rules are retained as evidence on
one relationship. These references describe configuration, not successful
traffic or application dependency.

Route target resource nodes represent the IDs in route entries. They do not
prove the target is otherwise inventoried, healthy, attached, or carrying
traffic. Security-group referenced-group rules remain non-traversable evidence.
S3 notification edges are collected in standard scans; their presence supports
a configured-event path for review, not proof that Lambda is authorized to run
or that an event was delivered. S3 bucket listing is account-wide and
paginated. Bucket configuration is read through the bucket's own AWS region;
when scanning multiple regions, each bucket is attached to its matching
regional inventory and buckets outside the selected regions are recorded
separately.

## IAM coverage and permission boundary

Optional IAM inventory can list users, groups, roles, locally managed policy
metadata, group membership, managed-policy attachments, and inline policy
names. It deliberately does not retrieve the policy documents or calculate
effective permissions. These inventory links are evidence of attachments and
membership only.

The optional IAM collection is off by default. Instance-profile membership
uses `iam:GetInstanceProfile`; basic IAM inventory uses IAM list actions for
users, groups, roles, local policies, memberships, attached managed policies,
and inline policy names. The basic inventory option is:

```sh
python3 run_live_pipeline.py --regions eu-north-1 --include-iam-inventory
```

It also maps EC2 instance → instance profile → role membership when
`--include-iam-instance-profiles` is explicitly enabled. Offline fake clients
test both collection paths. The most recent recorded live scan enabled only
instance-profile collection but found no in-scope EC2 instance profiles, so
the `GetInstanceProfile` authorization was not exercised. The new IAM
inventory has not yet been verified against a live account. Neither option
collects or evaluates role trust policies, managed or inline policy documents,
permissions boundaries, resource policies, organization controls, conditions,
or session context. CloudBlast therefore does not calculate effective
permissions.

An effective-permission study needs those policy and session evidence sources,
correct AWS policy evaluation (including conditions and explicit denies), and
validation against AWS authorization semantics. A role association alone does
not establish what an instance can do.

## Network and service-level evidence gaps

Route-table target references add network topology context, but no conclusion
about packet reachability follows. More complete reachability analysis would
need at least gateway attachments, NAT state, network ACLs, VPC endpoints,
peering/transit gateway attachments, public/private address assignments,
route propagation and state, and applicable security-group rules. Even then,
reachability should only be reported if the implementation evaluates the
relevant path and traffic tuple.

The standard scan covers ELBv2 target registration/health, Lambda function
configuration/event-source mappings, and S3 bucket notifications to Lambda.
They provide configuration evidence only. For S3 notifications, the read-only
scan needs `s3:GetBucketNotification`; it does not check Lambda resource-policy
permission or confirm event delivery. `--basic-scope-only` skips these research
extensions. Autoscaling groups,
databases, containers, and queues are not separately discovered. Runtime calls
require application telemetry or a clearly labeled architecture source.
CloudBlast does not claim runtime service dependency, failover behavior,
outage propagation, exploitability, or confirmed service impact from a
topology path.

## Confidence and unsupported relationships

`observed_configuration` marks a link directly present in API configuration.
`derived` marks a link computed from multiple observed facts, such as a subnet
using its VPC's main route table. `uncertain`, `low`, `unverified`, and
`not_scored` links remain candidate paths but mark the path uncertain. Unknown
relationship types and incompatible typed endpoints are reported and omitted
from traversal. Missing evidence is a coverage gap, not an inferred edge.

## Neo4j decision

Neo4j is not installed, configured, or integrated. The current research
prototype tests deterministic traversal on small report-based graphs, so an
in-memory graph is sufficient. A database becomes relevant only for durable
history, concurrent shared queries, graph-scale performance research, or a
controlled graph-backend comparison. None of those requirements currently
justifies adding Neo4j.

## Latest live verification (2026-11-30)

`python3 run_live_pipeline.py --regions eu-north-1 --include-iam-instance-profiles`
completed with `collection_status=complete`: 15 resources, 16 relationships,
one `VERSIONING_DISABLED` finding, and zero collection or monitoring errors.
The graph includes two active route-table → Internet Gateway (`routes_to`)
references with `DescribeRouteTables` provenance. The inventory contained no
EC2 instances or instance profiles, so it provides no instance-profile or role
membership evidence. `GetInstanceProfile` was marked `succeeded_empty_scope`;
the IAM permission itself was not exercised. These results describe that scan,
not broader AWS account coverage.
