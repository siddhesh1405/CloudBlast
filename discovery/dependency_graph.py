"""Validated in-memory graph view over CloudBlast's dependency-map schema.

This is a deterministic graph abstraction for queries and tests. It is not a
Neo4j adapter and does not persist data. Traversal returns possible topology
paths according to the existing relationship rules, never confirmed impact.
"""

from resource_discovery import IMPACT_RULES

DEFAULT_MAX_IMPACT_DEPTH = 4
MAX_IMPACT_DEPTH = 8

TRAVERSAL_RULES = {
    **IMPACT_RULES,
    # Live normalized edges encode the protected service as the target.
    "protected_by": {"source_to_target": False, "target_to_source": True},
    "runs_in": {"source_to_target": False, "target_to_source": True},
    "effective_for": {"source_to_target": True, "target_to_source": False},
    "has_instance_profile": {"source_to_target": True, "target_to_source": True},
    "includes_role": {"source_to_target": True, "target_to_source": True},
    "routes_to": {"source_to_target": False, "target_to_source": True},
    # Configured service wiring can suggest possible impact direction, but is
    # never evidence that live traffic or calls actually occurred.
    "assumes_role": {"source_to_target": False, "target_to_source": True},
    "triggers": {"source_to_target": True, "target_to_source": False},
    "forwards_to": {"source_to_target": False, "target_to_source": True},
    "registers_target": {"source_to_target": False, "target_to_source": True},
    "has_listener": {"source_to_target": True, "target_to_source": True},
    # IAM policy links are displayed as evidence only. Without policy
    # evaluation, they must not be used to infer permission impact paths.
}

# Event profiles use the same normalized evidence graph but answer different
# questions. Configuration review follows all explicitly traversable links;
# failure review omits configured event wiring that does not prove runtime
# invocation; security review omits storage-use and event-trigger links that
# do not establish an exposure path. These remain review candidates, never
# reachability or causal proof.
EVENT_TRAVERSAL_PROFILES = {
    "configuration_change": {
        **TRAVERSAL_RULES,
        # A Lambda configuration change can require review of its configured
        # execution role as well as consumers connected to the function.
        "assumes_role": {"source_to_target": True, "target_to_source": True},
    },
    "resource_failure": {key: value for key, value in TRAVERSAL_RULES.items()
                         if key != "triggers"},
    "security": {key: value for key, value in TRAVERSAL_RULES.items()
                 if key not in {"uses", "triggers"}},
}
RELATIONSHIP_ENDPOINT_TYPES = {
    "belongs_to": {("Subnet", "VPC"), ("SecurityGroup", "VPC"), ("RouteTable", "VPC"),
                    ("EC2Instance", "VPC"), ("IAMUser", "IAMGroup")},
    "attached_to": {("InternetGateway", "VPC"), ("NetworkInterface", "Subnet"),
                    ("SecurityGroup", "NetworkInterface")},
    "protected_by": {("NetworkInterface", "SecurityGroup"), ("EC2Instance", "SecurityGroup"),
                     ("LambdaFunction", "SecurityGroup")},
    # Configuration reference only: deliberately not in TRAVERSAL_RULES,
    # since a referenced SG rule does not establish packet reachability.
    "ingress_rule_references": {("SecurityGroup", "SecurityGroup")},
    "runs_in": {("EC2Instance", "Subnet"), ("LambdaFunction", "Subnet")},
    "effective_for": {("RouteTable", "Subnet")},
    "associated_with": {("RouteTable", "Subnet")},
    "routes_to": {("RouteTable", "InternetGateway"), ("RouteTable", "NATGateway"),
        ("RouteTable", "TransitGateway"), ("RouteTable", "NetworkInterface"),
        ("RouteTable", "VPCPeeringConnection"), ("RouteTable", "EC2Instance"),
        ("RouteTable", "EgressOnlyInternetGateway"), ("RouteTable", "LocalGateway"),
        ("RouteTable", "VirtualPrivateGateway"), ("RouteTable", "VpcEndpoint")},
    "has_instance_profile": {("EC2Instance", "IAMInstanceProfile")},
    "includes_role": {("IAMInstanceProfile", "IAMRole")},
    "deployed_in": {("EC2Instance", "Subnet")},
    "uses": {("EC2Instance", "EBSVolume"), ("EC2Instance", "NetworkInterface")},
    "assumes_role": {("LambdaFunction", "IAMRole")},
    "triggers": {("ExternalEventSource", "LambdaFunction"), ("S3Bucket", "LambdaFunction")},
    "forwards_to": {("LoadBalancer", "TargetGroup"), ("LoadBalancerListener", "TargetGroup")},
    "registers_target": {("TargetGroup", "EC2Instance"), ("TargetGroup", "LambdaFunction"),
                         ("TargetGroup", "ExternalTarget")},
    "has_listener": {("LoadBalancer", "LoadBalancerListener")},
    "policy_attached": {("IAMUser", "IAMPolicy"), ("IAMGroup", "IAMPolicy"), ("IAMRole", "IAMPolicy")},
    "inline_policy_named": {("IAMUser", "IAMInlinePolicy"), ("IAMGroup", "IAMInlinePolicy"),
                            ("IAMRole", "IAMInlinePolicy")},
}

AUDIT_RESOURCE_TYPES = {
    "AWS::EC2::Instance": "EC2Instance",
    "AWS::EC2::Volume": "EBSVolume",
    "AWS::EC2::NetworkInterface": "NetworkInterface",
    "AWS::EC2::VPC": "VPC",
    "AWS::EC2::Subnet": "Subnet",
    "AWS::EC2::SecurityGroup": "SecurityGroup",
    "AWS::Lambda::Function": "LambdaFunction",
    "AWS::S3::Bucket": "S3Bucket",
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "LoadBalancer",
}


class DependencyGraph:
    def __init__(self, dependency_map):
        if not isinstance(dependency_map, dict):
            raise ValueError("Dependency map must be an object.")
        nodes = dependency_map.get("resources")
        edges = dependency_map.get("dependencies")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError("Dependency map must contain resources and dependencies lists.")

        self.nodes = {}
        for node in nodes:
            if not isinstance(node, dict) or not node.get("id") or not node.get("type"):
                raise ValueError("Each graph resource must contain type and id.")
            key = (node["type"], node["id"])
            if key in self.nodes:
                raise ValueError(f"Duplicate graph resource: {key[0]}:{key[1]}.")
            self.nodes[key] = node

        self.traversable_relationships = set(TRAVERSAL_RULES)

        self.edges = []
        self.validation_warnings = []
        self.duplicate_edge_count = 0
        self.uncertain_edge_count = 0
        self.unsupported_relationship_count = 0
        seen = set()
        for edge in edges:
            if not isinstance(edge, dict):
                raise ValueError("Each graph dependency must be an object.")
            source = (edge.get("source_type"), edge.get("source"))
            target = (edge.get("target_type"), edge.get("target"))
            relation = edge.get("relationship")
            if not all(source) or not all(target) or not relation:
                raise ValueError("Each dependency must identify typed source, target, and relationship.")
            if source not in self.nodes or target not in self.nodes:
                self.validation_warnings.append({"code": "EDGE_ENDPOINT_MISSING", "source": source,
                    "target": target, "relationship": relation})
                continue
            allowed_pairs = RELATIONSHIP_ENDPOINT_TYPES.get(relation)
            if allowed_pairs is not None and (source[0], target[0]) not in allowed_pairs:
                self.validation_warnings.append({"code": "EDGE_ENDPOINT_TYPES_UNSUPPORTED", "source": source,
                    "target": target, "relationship": relation})
                continue
            if allowed_pairs is None:
                self.unsupported_relationship_count += 1
                self.validation_warnings.append({"code": "UNSUPPORTED_RELATIONSHIP", "source": source,
                    "target": target, "relationship": relation})
                continue
            signature = (source, target, relation)
            if signature in seen:
                self.duplicate_edge_count += 1
                continue
            seen.add(signature)
            self.edges.append(dict(edge))
            if str(edge.get("confidence", "not_scored")).lower() in {"uncertain", "low", "unverified", "not_scored"}:
                self.uncertain_edge_count += 1

    def resource(self, resource_type, resource_id):
        return self.nodes.get((resource_type, resource_id))

    @staticmethod
    def _step(edge, current, relationship, rules_override=None):
        if edge.get("relationship") != relationship:
            return None
        source = (edge["source_type"], edge["source"])
        target = (edge["target_type"], edge["target"])
        rules = rules_override or TRAVERSAL_RULES.get(relationship, {})
        if source == current and rules.get("source_to_target"):
            return target, "source_to_target"
        if target == current and rules.get("target_to_source"):
            return source, "target_to_source"
        return None

    def possible_impact_paths(self, resource_type, resource_id, max_depth=DEFAULT_MAX_IMPACT_DEPTH,
                              scenario_type=None):
        """Return shortest topology paths with a finite, configurable depth cap.

        Only relationships with explicit direction rules are traversed. One
        deterministic shortest path is returned per typed target. This is a
        candidate topology query, not causal or service-impact proof.
        """
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= MAX_IMPACT_DEPTH:
            raise ValueError(f"max_depth must be an integer from 1 to {MAX_IMPACT_DEPTH}.")
        root = (resource_type, resource_id)
        if root not in self.nodes:
            raise ValueError(f"Resource not found: {resource_type}:{resource_id}")
        if scenario_type is not None and scenario_type not in EVENT_TRAVERSAL_PROFILES:
            raise ValueError("scenario_type must be configuration_change, resource_failure, or security.")
        event_rules = EVENT_TRAVERSAL_PROFILES.get(scenario_type)
        allowed_relationships = (set(event_rules)
                                 if scenario_type is not None else self.traversable_relationships)
        adjacency = {node: [] for node in self.nodes}
        for edge in self.edges:
            if edge["relationship"] not in allowed_relationships:
                continue
            rules = event_rules.get(edge["relationship"]) if event_rules is not None else None
            for current in ((edge["source_type"], edge["source"]), (edge["target_type"], edge["target"])):
                result = self._step(edge, current, edge["relationship"], rules)
                if result:
                    neighbour, direction = result
                    step = {"source": edge["source"], "source_type": edge["source_type"],
                            "target": edge["target"], "target_type": edge["target_type"],
                            "relationship": edge["relationship"], "traversal_direction": direction,
                            "evidence": edge.get("evidence"),
                            "evidence_source": edge.get("evidence_source", "dependency_map"),
                            "confidence": edge.get("confidence", "not_scored"),
                            "evidence_class": ("uncertain" if str(edge.get("confidence", "not_scored")).lower()
                                in {"uncertain", "low", "unverified", "not_scored"} else
                                "inferred" if str(edge.get("confidence", "not_scored")).lower() == "derived" else "observed_configuration")}
                    adjacency[current].append((neighbour, step))
        for node in adjacency:
            adjacency[node].sort(key=lambda item: (item[0], item[1]["relationship"], item[1]["traversal_direction"]))
        paths = {}
        frontier = [(root, [])]
        visited = {root}
        while frontier:
            current, path = frontier.pop(0)
            if len(path) >= max_depth:
                continue
            for neighbour, step in adjacency[current]:
                if neighbour in visited:
                    continue
                next_path = path + [step]
                visited.add(neighbour)
                paths[neighbour] = next_path
                frontier.append((neighbour, next_path))
        results = []
        for target, path in sorted(paths.items()):
            uncertain_steps = [step for step in path if step.get("evidence_class") == "uncertain"]
            results.append({"resource_type": target[0], "resource_id": target[1], "path": path,
                "confidence": "topology_based", "certainty": "uncertain_topology" if uncertain_steps else "topology_based",
                "has_uncertain_edges": bool(uncertain_steps),
                "uncertainty_reasons": [f"{step['relationship']} edge confidence is {step.get('confidence')}"
                                        for step in uncertain_steps],
                "scenario_type": scenario_type,
                "confirmed_impact": False})
        return results

    def validation_report(self):
        adjacency = {key: [] for key in self.nodes}
        for edge in self.edges:
            # A security group referencing itself in an ingress rule is a
            # valid AWS configuration relationship, not a dependency-graph
            # cycle. Keep the evidence edge, but don't flag it as a cycle.
            if (edge.get("relationship") == "ingress_rule_references"
                    and edge.get("source_type") == edge.get("target_type") == "SecurityGroup"
                    and edge.get("source") == edge.get("target")):
                continue
            adjacency[(edge["source_type"], edge["source"])].append((edge["target_type"], edge["target"]))
        colors, parent, cycles = {}, {}, []
        cycle_signatures = set()
        for start in self.nodes:
            if colors.get(start, 0):
                continue
            colors[start] = 1
            stack = [(start, iter(adjacency[start]))]
            while stack:
                node, neighbours = stack[-1]
                try:
                    neighbour = next(neighbours)
                except StopIteration:
                    colors[node] = 2
                    stack.pop()
                    continue
                color = colors.get(neighbour, 0)
                if color == 0:
                    parent[neighbour] = node
                    colors[neighbour] = 1
                    stack.append((neighbour, iter(adjacency[neighbour])))
                elif color == 1:
                    cycle = [node]
                    while cycle[-1] != neighbour and cycle[-1] in parent:
                        cycle.append(parent[cycle[-1]])
                    cycle.reverse()
                    cycle.append(neighbour)
                    signature = tuple(cycle)
                    if signature not in cycle_signatures:
                        cycle_signatures.add(signature)
                        cycles.append({"code": "GRAPH_CYCLE", "resources": cycle})
        warnings = list(self.validation_warnings) + cycles
        return {"node_count": len(self.nodes), "edge_count": len(self.edges),
                "duplicate_edge_count_removed": self.duplicate_edge_count,
                "duplicate_edges_removed": self.duplicate_edge_count > 0,
                "uncertain_edge_count": self.uncertain_edge_count,
                "unsupported_relationship_count": self.unsupported_relationship_count,
                "cycle_count": len(cycles), "warnings": warnings,
                "backend": "in_memory_dependency_map", "persistent": False}


def _resource_aliases(resource):
    return {str(resource.get(field)) for field in ("id", "name", "arn", "resource_arn")
            if resource.get(field)}


def _audit_alias_index(graph):
    aliases = {}
    for key, resource in graph.nodes.items():
        for alias in _resource_aliases(resource):
            aliases.setdefault(alias, set()).add(key)
    return aliases


def _match_audit_resource(resource_type, resource_id, graph, aliases):
    """Resolve audit references by exact identifier/name and compatible type."""
    if not resource_id:
        return None
    keys = aliases.get(str(resource_id), set())
    mapped_type = AUDIT_RESOURCE_TYPES.get(resource_type, resource_type)
    if mapped_type:
        typed = [key for key in keys if key[0] == mapped_type]
        return typed[0] if len(typed) == 1 else None
    return next(iter(keys)) if len(keys) == 1 else None


def _correlate_evidence(graph, paths, monitoring=None, audit=None):
    """Attach exact-identity evidence to topology candidates without causal claims."""
    monitoring = monitoring if isinstance(monitoring, dict) else {}
    audit = audit if isinstance(audit, dict) else {}
    audit_data = audit.get("audit_evidence", audit)
    if not isinstance(audit_data, dict):
        audit_data = {}
    aliases = _audit_alias_index(graph)
    signals = monitoring.get("signals", [])
    metric_errors = monitoring.get("collection_errors", [])
    coverage = monitoring.get("metric_coverage", {})
    config_items = audit_data.get("config_latest_items", [])
    events = audit_data.get("cloudtrail_events", [])

    for path in paths:
        key = (path["resource_type"], path["resource_id"])
        resource = graph.resource(*key) or {"type": key[0], "id": key[1]}
        path_aliases = _resource_aliases(resource)
        path["observed_evidence"] = {
            "monitoring_signals": [
                {field: signal.get(field) for field in (
                    "metric", "namespace", "status", "value", "average", "timestamp",
                    "window_start", "window_end", "threshold", "threshold_source", "unit", "region")
                 if signal.get(field) is not None}
                for signal in signals if isinstance(signal, dict)
                and signal.get("resource_id") == key[1]
                and signal.get("resource_type") == key[0]
            ],
            "monitoring_collection_errors": [
                {field: error.get(field) for field in ("metric", "operation", "status", "reason")
                 if error.get(field) is not None}
                for error in metric_errors if isinstance(error, dict)
                and error.get("resource_id") in path_aliases
                and (not error.get("resource_type") or error.get("resource_type") == key[0])
            ],
            "metric_coverage": None,
            "aws_config_history": [],
            "cloudtrail_events": [],
        }
        coverage_entry = coverage.get(key[0], {}) if isinstance(coverage, dict) else {}
        if isinstance(coverage_entry, dict):
            resource_coverage = coverage_entry.get("resources", [])
            matching_coverage = next((item for item in resource_coverage
                if isinstance(item, dict) and item.get("resource_id") == key[1]), None)
            path["observed_evidence"]["metric_coverage"] = (
                dict(matching_coverage) if matching_coverage else
                {field: coverage_entry.get(field) for field in ("status", "note")
                 if coverage_entry.get(field) is not None} or None
            )

    for item in config_items:
        if not isinstance(item, dict):
            continue
        key = _match_audit_resource(item.get("resource_type"), item.get("resource_id"), graph, aliases)
        if key is None:
            continue
        for path in paths:
            if (path["resource_type"], path["resource_id"]) == key:
                path["observed_evidence"]["aws_config_history"].append({
                    field: item.get(field) for field in ("capture_time", "status", "configuration_state_id")
                    if item.get(field) is not None
                })

    for event in events:
        if not isinstance(event, dict):
            continue
        matched = set()
        for reference in event.get("Resources", []) or []:
            if not isinstance(reference, dict):
                continue
            key = _match_audit_resource(reference.get("ResourceType"), reference.get("ResourceName"), graph, aliases)
            if key:
                matched.add(key)
        for path in paths:
            key = (path["resource_type"], path["resource_id"])
            if key in matched:
                path["observed_evidence"]["cloudtrail_events"].append({
                    "event_id": event.get("EventId"), "event_name": event.get("EventName"),
                    "event_source": event.get("EventSource"), "event_time": event.get("EventTime"),
                    "read_only": event.get("ReadOnly"),
                })


def analyze_live_impacts(dependency_map, findings, max_depth=DEFAULT_MAX_IMPACT_DEPTH,
                         monitoring=None, audit=None):
    """Summarize topology paths and correlate available resource-level evidence."""
    graph = DependencyGraph(dependency_map)
    assessments = []
    for finding in findings:
        paths = graph.possible_impact_paths(finding.get("resource_type"), finding.get("resource_id"), max_depth=max_depth)
        _correlate_evidence(graph, paths, monitoring=monitoring, audit=audit)
        assessments.append({"finding_id": finding.get("finding_id"), "code": finding.get("code"),
            "category": finding.get("category"),
            "resource_type": finding.get("resource_type"), "resource_id": finding.get("resource_id"),
            "potentially_affected_resources": paths, "potential_resource_count": len(paths),
            "confirmed_affected_resource_count": 0,
            "interpretation": "Graph paths are possible topology impact; they do not confirm service impact."})
    security = [item for item in assessments if item.get("category") == "security"]
    reliability = [item for item in assessments if item["code"] and
                   (item["code"].startswith(("INSTANCE_", "SYSTEM_STATUS_", "BLACKHOLE_", "NO_", "SUBNET_")) or item.get("resource_type") in {"RouteTable", "Subnet", "EC2Instance"})]
    audit_input = audit if isinstance(audit, dict) else {}
    audit_data = audit_input.get("audit_evidence", audit_input)
    operation_status = audit_input.get("operation_status", {})
    if not isinstance(audit_data, dict):
        audit_data = {}
    if not isinstance(operation_status, dict):
        operation_status = {}
    correlation = {
        "monitoring_collection_status": (monitoring or {}).get("collection_status", "not_provided"),
        "monitoring_signal_count": len((monitoring or {}).get("signals", [])),
        "monitoring_error_count": len((monitoring or {}).get("collection_errors", [])),
        "aws_config_status": audit_data.get("config_status", "not_requested"),
        "aws_config_collection_status": operation_status.get("DescribeConfigurationRecorderStatus", "not_requested"),
        "aws_config_history_item_count": len(audit_data.get("config_latest_items", [])),
        "cloudtrail_collection_status": operation_status.get("LookupEvents", "not_requested"),
        "cloudtrail_event_count": len(audit_data.get("cloudtrail_events", [])),
        "cloudtrail_window_start": audit_data.get("cloudtrail_window_start"),
        "cloudtrail_window_end": audit_data.get("cloudtrail_window_end"),
        "causal_relationship_established": False,
        "note": "Evidence is linked by exact resource identity; temporal or topology correlation does not establish causation or confirmed service impact."
    }
    return {"mode": "read_only_topology_analysis", "max_path_depth": max_depth,
            "graph_validation": graph.validation_report(),
            "evidence_correlation": correlation,
            "finding_assessments": assessments,
            "security_impact_analysis": {"status": "evidence_limited", "findings": security,
                "confidence": "LOW", "unknowns": ["Effective reachability and exploitability are not established by graph links alone.",
                    "IAM principals and policy evaluation are not collected by this pipeline."]},
            "reliability_impact_analysis": {"status": "topology_only", "findings": reliability,
                "confidence": "LOW", "unknowns": ["No live service dependency or failover behavior is confirmed.",
                    "Topology paths indicate possible dependents, not observed outage impact."]}}


def analyze_scenario(dependency_map, scenario, max_depth=DEFAULT_MAX_IMPACT_DEPTH):
    """Analyze a hypothetical scenario without mutating resources or AWS."""
    if not isinstance(scenario, dict):
        raise ValueError("Scenario must be an object.")
    if scenario.get("schema_version") != 1 or not scenario.get("scenario_id"):
        raise ValueError("Scenario requires schema_version 1 and scenario_id.")
    kind = scenario.get("scenario_type")
    if kind not in {"configuration_change", "resource_failure", "security"}:
        raise ValueError("scenario_type must be configuration_change, resource_failure, or security.")
    if not isinstance(scenario.get("event_type"), str) or not scenario["event_type"]:
        raise ValueError("Scenario must specify event_type.")
    if not isinstance(scenario.get("expected_impact_category"), str) or not scenario["expected_impact_category"]:
        raise ValueError("Scenario must specify expected_impact_category.")
    target = scenario.get("target_resource")
    if not isinstance(target, dict) or not target.get("resource_type") or not target.get("resource_id"):
        raise ValueError("Scenario must identify target_resource.resource_type and resource_id.")
    evidence = scenario.get("evidence", {})
    assumptions = scenario.get("assumptions", [])
    if (not isinstance(evidence, dict) or not isinstance(assumptions, list)
            or any(not isinstance(item, str) or not item for item in assumptions)):
        raise ValueError("Scenario evidence must be an object and assumptions must be non-empty strings.")

    graph = DependencyGraph(dependency_map)
    if graph.resource(target["resource_type"], target["resource_id"]) is None:
        raise ValueError(f"Scenario target resource not found: {target['resource_type']}:{target['resource_id']}")
    paths = graph.possible_impact_paths(target["resource_type"], target["resource_id"],
                                        max_depth=max_depth, scenario_type=kind)
    affected = [{"resource_type": item["resource_type"], "resource_id": item["resource_id"]}
                for item in paths]
    event_context = {
        "configuration_change": {
            "assessment_type": "configuration_change_impact",
            "focus": "Resources connected to the proposed change that should be reviewed before rollout.",
            "verification_guidance": [
                "Review the changed fields and each connected resource's configuration.",
                "Confirm the rollout and rollback plan with the service owner."
            ]
        },
        "resource_failure": {
            "assessment_type": "reliability_impact",
            "focus": "Resources that may depend on or be associated with the unavailable resource.",
            "verification_guidance": [
                "Check health and monitoring signals for the connected resources.",
                "Verify failover and recovery state independently."
            ]
        },
        "security": {
            "assessment_type": "security_impact_review",
            "focus": "Connected resources that may need security investigation.",
            "verification_guidance": [
                "Verify effective access and network reachability with security controls.",
                "Correlate the scenario with audit or flow-log evidence."
            ]
        }
    }[kind]
    assessment = {"status": "scenario_topology_estimate", "confidence": "LOW",
                  **event_context,
                  "traversal_profile": kind,
                  "excluded_relationships": sorted(set(TRAVERSAL_RULES) - set(EVENT_TRAVERSAL_PROFILES[kind])),
                  "confirmed_affected_resource_count": 0,
                  "potentially_affected_resource_count": len(affected),
                  "potentially_affected_resources": affected,
                  "paths": paths,
                  "limitations": ["Scenario is hypothetical and did not change AWS resources.",
                                  "Graph paths indicate possible dependency, not observed service impact.",
                                  "Missing or unsupported relationships can omit affected resources."]}
    report = {"schema_version": 1, "mode": "hypothetical_scenario_analysis",
              "max_path_depth": max_depth,
              "scenario_data_origin": "synthetic_fixture" if scenario.get("synthetic", True) else "operator_supplied",
              "aws_api_calls": False, "aws_modifications": False, "scenario": dict(scenario),
              "target_resource_found": graph.resource(target["resource_type"], target["resource_id"]) is not None,
              "blast_radius": {"potential_resource_count": len(affected), "confirmed_resource_count": 0,
                               "resource_ids": sorted(item["resource_id"] for item in affected)},
              "graph_validation": graph.validation_report(), "impact_analysis": assessment}
    if kind == "security":
        report["security_impact_analysis"] = {**assessment,
            "evidence_basis": "scenario evidence supplied by caller; not an AWS live observation",
            "severity": scenario.get("severity", "unclassified"),
            "unknowns": ["Exploitability and effective reachability have not been independently proven."]}
    if kind == "resource_failure":
        report["reliability_impact_analysis"] = {**assessment,
            "evidence_basis": "hypothetical resource failure; not an AWS health observation",
            "unknowns": ["Service health and failover behavior were not observed or tested."]}
    return report
