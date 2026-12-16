# Impact analysis contract

## Graph and edge direction

CloudBlast reads a normalized `dependency_map` containing typed nodes
(`type`, `id`) and typed directed edges (`source`, `source_type`, `target`,
`target_type`, `relationship`). Edges emitted by live normalization include an
`evidence_source`, an `evidence` object, and a confidence label. The dashboard
shows provenance and confidence; path steps classify evidence as observed
configuration, inferred (`derived`), or uncertain. Unsupported relationship
names and incompatible typed endpoints are excluded from traversal and
reported by graph validation. Main-route
table `effective_for` edges are derived from the observed main association
plus the absence of an explicit subnet association; they are labeled
`derived`, not observed direct associations.

The `DependencyGraph` traversal follows source/target flags in
`TRAVERSAL_RULES` using deterministic breadth-first search. It returns one
shortest representative path per typed resource. The default maximum depth is
4; callers can set 1–8 hops (`--max-impact-depth` in the scenario runner).
The hard ceiling prevents unbounded traversal. Increasing depth can add
topology candidates and false positives; it does not add evidence. Current
directions include:

| Relationship | Traversable direction(s) | Interpretation in current model |
|---|---|---|
| `belongs_to` | target to source | A parent VPC may have candidate child resources. |
| `attached_to` | both directions | An attachment can expose candidate resources at either endpoint. |
| `associated_with` | both directions | Route-table/subnet association query is supported in both directions. |
| `routes_to` | target to source | A route target may lead to route-table candidates; a route entry does not prove traffic reachability. |
| `deployed_in` | source to target | An instance may lead to its placement subnet. |
| `uses` | both directions | A declared resource-use edge is traversable either way. |
| `protected_by` | target to source | A security group may lead to the interface or instance it protects. |
| `runs_in` | target to source | A subnet may lead to instances placed in it. |
| `effective_for` | source to target | A main route table may lead to subnets using it implicitly. |
| `has_instance_profile` | both directions | Optional EC2 instance-profile association from `DescribeInstances`; no role policy is implied. |
| `includes_role` | both directions | Optional role membership from `iam:GetInstanceProfile`; no effective permission is implied. |
| `triggers` | source to target | Configured event flow to Lambda, including S3 bucket notifications in standard scans; this does not prove invocation permission, delivery, or runtime service impact. |

Unknown relationship names are reported and not used for traversal. Known
relationships with unsupported endpoint-type pairs are reported and ignored.
Paths are possible topology paths, never proof of service use, causal
propagation, reachability, or confirmed impact. Only the shortest path per
target is reported, so alternate paths are omitted. Disconnected nodes remain
unaffected in the query; unsupported links are not traversed. A path's depth
does not validate the underlying AWS configuration or runtime behavior.

## Validation and edge cases

The graph view rejects duplicate typed nodes and malformed edges, deduplicates
identical typed edges, reports dangling endpoints, reports directed cycles,
and keeps duplicate IDs of different resource types distinct. Cycle reporting
is structural; traversal keeps a visited typed-node set and has a finite depth
cap, so cycles cannot cause an unbounded walk. Edges explicitly marked
`uncertain`, `low`, `unverified`, or `not_scored` (including a missing
confidence field) remain possible candidates but mark the returned path
`uncertain_topology`. Such candidates are not
confirmed impacts.

Offline impact-evaluation labels are written independently in
`evaluation/impact_dataset.py` as typed target resources, every typed node in
each expected path, and explicit relationship/direction steps. The evaluator
checks the path against fixture edges, then compares that label with the
engine's returned typed node sequence and edge directions; it does not ask
the impact engine to generate its labels. Positive cases include direct and transitive paths,
configuration, resource-failure, and security events; negative cases include
disconnected and unsupported paths. A dedicated edge-case fixture has a
cycle, duplicate edge, dangling endpoint, and uncertain relationship. Labels
are synthetic expectations about candidate topology paths, not real AWS
outcomes.

Scenario type now selects an explicit traversal profile as well as assessment
guidance. A `configuration_change` follows supported configuration links and
permits both directions for a Lambda execution-role reference so reviewers can
inspect the function's configured role. A `resource_failure` follows declared
resource use, placement, attachments, and load-balancer registration paths,
while excluding `triggers` because event wiring alone does not establish a
runtime dependency. A `security` event excludes `uses` and `triggers`; it
focuses on supported protection, attachment, and network-configuration paths.
Each result records its scenario type, selected traversal profile, and excluded
relationship kinds. These profiles change which candidates are returned; they
do not make a path proof of reachability, causation, or service impact.

Assessment guidance remains distinct: configuration changes call for
rollout/configuration review, failures call for health and failover checks, and
security events call for access, reachability, and audit evidence. These prompts
guide investigation; they are not findings that the checks have already passed.

## Snapshot change analysis

When two saved dependency snapshots are compared, added resources are assessed
against the current graph, removed resources against the previous graph, and
modified resources against the current graph. The changed resource is looked
up by both type and ID, then queried with the same bounded
`DependencyGraph.possible_impact_paths` traversal used by scenario analysis.
The result includes typed candidate resources and their paths. It is a review
surface for possible change impact, not evidence that the change caused a
runtime effect or service disruption.

## Monitoring and audit evidence correlation

The live report can attach CloudWatch signals and collection errors, AWS Config
history, and CloudTrail events to graph candidates. Monitoring records match
by resource type and ID. AWS Config and CloudTrail references use exact
resource identifiers or names, with known AWS resource types mapped to the
CloudBlast type. Ambiguous or incompatible references are not attached.
Monitoring coverage is included so a missing sample is not presented as a
healthy resource.

The dashboard shows matched records under each connected resource. Evidence
timestamps and graph paths help an operator review related observations, but
the report explicitly keeps confirmed impact at zero and states that
co-occurrence does not establish cause. An unavailable collector, an empty
event window, or a metric with no data remains distinct from a positive health
observation.

## Limits

The live graph is a validated in-memory view over the saved report; it has no
database persistence. `DependencyGraph` does not prove that a dependency is
used at runtime. Optional IAM profile collection maps instance→profile→role
membership only; it does not fetch policies or evaluate effective permissions.
Opt-in S3 bucket notification collection can add S3→Lambda paths from
`GetBucketNotificationConfiguration`; this is notification configuration
evidence only and does not establish that Lambda can be invoked. A finding on
an S3 bucket with no configured notification or other supported edge correctly
has no downstream path in the current graph.
Missing discovery, unsupported edge types, or incomplete
collection can omit candidates. A path's reported blast-radius count is a
count of distinct possible typed resources, not an outage count. Confidence
is intentionally low/topology-based and confirmed impact remains zero unless
separate operational evidence is added.

For metric definitions, edge collection, and the IAM/service dependency gap,
see [DEPENDENCY_COVERAGE.md](DEPENDENCY_COVERAGE.md).
