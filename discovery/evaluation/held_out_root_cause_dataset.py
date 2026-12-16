"""Held-out synthetic scenarios for root-cause generalisation evaluation.

These scenarios are separate from the Batch 11/12 reference dataset. They are
not used to tune ranking weights. Labels describe injected faults in synthetic
topologies, not observed production causality.
"""
from copy import deepcopy


def _resource(rid, rtype):
    return {"id": rid, "type": rtype}


def _edge(source, source_type, target, target_type, relationship):
    return {
        "source": source, "source_type": source_type,
        "target": target, "target_type": target_type,
        "relationship": relationship,
    }


def _finding(fid, rid, rtype, severity="HIGH", code="SYNTHETIC_FAILURE"):
    return {
        "finding_id": fid, "resource_id": rid, "resource_type": rtype,
        "severity": severity, "code": code,
        "title": f"Synthetic held-out finding {fid}",
        "description": "Controlled held-out evaluation observation.",
        "evidence": {"synthetic": True},
        "recommendation": "Investigate the underlying condition.",
    }


def _case(cid, finding_ids, roots, rationale):
    return {
        "case_id": cid,
        "finding_ids": list(finding_ids),
        "expected_root_resource_ids": list(roots),
        "rationale": rationale,
    }


def _scenario(sid, resources, edges, findings, cases, tags):
    return {
        "scenario_id": sid,
        "split": "held_out",
        "dependency_map": {"resources": resources, "dependencies": edges},
        "findings": findings,
        "cases": cases,
        "tags": tags,
    }


def build_held_out_root_cause_scenarios():
    """Return a fresh copy of the held-out generalisation dataset."""
    scenarios = [
        _scenario(
            "HOLD-01-API-COMPUTE-DATA-CASCADE",
            [_resource("api-1", "APIGateway"), _resource("fn-1", "LambdaFunction"),
             _resource("db-1", "DynamoDBTable"), _resource("queue-1", "SQSQueue")],
            [_edge("api-1", "APIGateway", "fn-1", "LambdaFunction", "propagates_to"),
             _edge("fn-1", "LambdaFunction", "db-1", "DynamoDBTable", "depends_on"),
             _edge("fn-1", "LambdaFunction", "queue-1", "SQSQueue", "causes")],
            [_finding("h01", "api-1", "APIGateway", "MEDIUM"),
             _finding("h02", "db-1", "DynamoDBTable", "CRITICAL"),
             _finding("h03", "queue-1", "SQSQueue", "HIGH")],
            [_case("hc-01", ["h01", "h02", "h03"], ["api-1"],
                   "An upstream API fault produces symptoms in compute dependencies.")],
            ["held_out", "multi_hop", "mixed_resource_types", "competing_severity"]
        ),
        _scenario(
            "HOLD-02-NETWORK-TO-WORKLOAD",
            [_resource("rt-1", "RouteTable"), _resource("sub-1", "Subnet"),
             _resource("eni-1", "NetworkInterface"), _resource("ec2-1", "EC2Instance")],
            [_edge("rt-1", "RouteTable", "sub-1", "Subnet", "propagates_to"),
             _edge("sub-1", "Subnet", "eni-1", "NetworkInterface", "depends_on"),
             _edge("eni-1", "NetworkInterface", "ec2-1", "EC2Instance", "propagates_to")],
            [_finding("h04", "rt-1", "RouteTable", "HIGH"),
             _finding("h05", "ec2-1", "EC2Instance", "CRITICAL")],
            [_case("hc-02", ["h04", "h05"], ["rt-1"],
                   "A route-table fault is observed at a downstream workload.")],
            ["held_out", "multi_hop", "unobserved_intermediates", "network"]
        ),
        _scenario(
            "HOLD-03-INDEPENDENT-SIMULTANEOUS-FAILURES",
            [_resource("rds-a", "RDSInstance"), _resource("app-a", "EC2Instance"),
             _resource("bucket-b", "S3Bucket"), _resource("job-b", "LambdaFunction")],
            [_edge("rds-a", "RDSInstance", "app-a", "EC2Instance", "propagates_to"),
             _edge("bucket-b", "S3Bucket", "job-b", "LambdaFunction", "causes")],
            [_finding("h06", "rds-a", "RDSInstance", "HIGH"),
             _finding("h07", "app-a", "EC2Instance", "CRITICAL"),
             _finding("h08", "bucket-b", "S3Bucket", "MEDIUM"),
             _finding("h09", "job-b", "LambdaFunction", "HIGH")],
            [_case("hc-03a", ["h06", "h07"], ["rds-a"],
                   "First independent fault domain."),
             _case("hc-03b", ["h08", "h09"], ["bucket-b"],
                   "Second independent fault domain.")],
            ["held_out", "simultaneous_failures", "disconnected_components"]
        ),
        _scenario(
            "HOLD-04-TWO-ROOTS-CONVERGE",
            [_resource("root-a", "Service"), _resource("root-b", "Service"),
             _resource("shared", "MessageBroker"), _resource("consumer", "Worker")],
            [_edge("root-a", "Service", "shared", "MessageBroker", "propagates_to"),
             _edge("root-b", "Service", "shared", "MessageBroker", "propagates_to"),
             _edge("shared", "MessageBroker", "consumer", "Worker", "depends_on")],
            [_finding("h10", "root-a", "Service", "HIGH"),
             _finding("h11", "root-b", "Service", "MEDIUM"),
             _finding("h12", "shared", "MessageBroker", "CRITICAL"),
             _finding("h13", "consumer", "Worker", "HIGH")],
            [_case("hc-04", ["h10", "h11", "h12", "h13"], ["root-a", "root-b"],
                   "Two injected upstream faults converge on shared downstream services.")],
            ["held_out", "multiple_roots", "overlapping_paths", "ambiguous_evidence"]
        ),
        _scenario(
            "HOLD-05-UNKNOWN-RELATIONSHIP",
            [_resource("origin", "CloudService"), _resource("observer", "CloudService")],
            [_edge("origin", "CloudService", "observer", "CloudService", "associated_with")],
            [_finding("h14", "origin", "CloudService", "MEDIUM"),
             _finding("h15", "observer", "CloudService", "CRITICAL")],
            [_case("hc-05", ["h14", "h15"], ["origin"],
                   "The topology is connected but its relationship is not declared causal.")],
            ["held_out", "unknown_relationship", "uncertain_direction"]
        ),
        _scenario(
            "HOLD-06-SPARSE-TELEMETRY-DEEP-CHAIN",
            [_resource("control", "ControlPlane"), _resource("service", "Service"),
             _resource("node", "ComputeNode"), _resource("storage", "Storage")],
            [_edge("control", "ControlPlane", "service", "Service", "causes"),
             _edge("service", "Service", "node", "ComputeNode", "propagates_to"),
             _edge("node", "ComputeNode", "storage", "Storage", "depends_on")],
            [_finding("h16", "control", "ControlPlane", "LOW"),
             _finding("h17", "storage", "Storage", "CRITICAL")],
            [_case("hc-06", ["h16", "h17"], ["control"],
                   "Only the initiating control plane and distant storage symptom are observed.")],
            ["held_out", "sparse_telemetry", "deep_chain"]
        ),
        _scenario(
            "HOLD-07-SEVERITY-TRAP",
            [_resource("origin", "NetworkService"), _resource("mid", "Proxy"),
             _resource("leaf", "Application")],
            [_edge("origin", "NetworkService", "mid", "Proxy", "propagates_to"),
             _edge("mid", "Proxy", "leaf", "Application", "propagates_to")],
            [_finding("h18", "origin", "NetworkService", "LOW"),
             _finding("h19", "mid", "Proxy", "CRITICAL"),
             _finding("h20", "leaf", "Application", "CRITICAL")],
            [_case("hc-07", ["h18", "h19", "h20"], ["origin"],
                   "Downstream symptoms have much higher severity than the injected origin.")],
            ["held_out", "severity_trap", "multi_hop"]
        ),
        _scenario(
            "HOLD-08-REPEATED-ROOT-EVIDENCE",
            [_resource("iam-role", "IAMRole"), _resource("function", "LambdaFunction"),
             _resource("table", "DynamoDBTable")],
            [_edge("iam-role", "IAMRole", "function", "LambdaFunction", "causes"),
             _edge("function", "LambdaFunction", "table", "DynamoDBTable", "depends_on")],
            [_finding("h21", "iam-role", "IAMRole", "MEDIUM"),
             _finding("h22", "iam-role", "IAMRole", "LOW"),
             _finding("h23", "function", "LambdaFunction", "HIGH"),
             _finding("h24", "table", "DynamoDBTable", "HIGH")],
            [_case("hc-08", ["h21", "h22", "h23", "h24"], ["iam-role"],
                   "Multiple distinct observations corroborate an upstream identity fault.")],
            ["held_out", "multiple_findings", "corroboration"]
        ),
        _scenario(
            "HOLD-09-CYCLE-AND-ALTERNATE-PATH",
            [_resource("source", "Service"), _resource("worker-a", "Worker"),
             _resource("worker-b", "Worker"), _resource("sink", "Database")],
            [_edge("source", "Service", "worker-a", "Worker", "propagates_to"),
             _edge("worker-a", "Worker", "worker-b", "Worker", "depends_on"),
             _edge("worker-b", "Worker", "worker-a", "Worker", "propagates_to"),
             _edge("worker-b", "Worker", "sink", "Database", "causes")],
            [_finding("h25", "source", "Service", "HIGH"),
             _finding("h26", "worker-b", "Worker", "CRITICAL"),
             _finding("h27", "sink", "Database", "MEDIUM")],
            [_case("hc-09", ["h25", "h26", "h27"], ["source"],
                   "A cycle and alternate path exist downstream of the injected source.")],
            ["held_out", "cycle", "alternate_paths", "multi_hop"]
        ),
        _scenario(
            "HOLD-10-HIGH-DEGREE-DOWNSTREAM-SYMPTOM",
            [_resource("cause", "Gateway"), _resource("symptom", "Service"),
             _resource("peer-1", "Service"), _resource("peer-2", "Service"),
             _resource("peer-3", "Service"), _resource("peer-4", "Service")],
            [_edge("cause", "Gateway", "symptom", "Service", "causes"),
             _edge("symptom", "Service", "peer-1", "Service", "depends_on"),
             _edge("symptom", "Service", "peer-2", "Service", "depends_on"),
             _edge("symptom", "Service", "peer-3", "Service", "depends_on"),
             _edge("symptom", "Service", "peer-4", "Service", "depends_on")],
            [_finding("h28", "cause", "Gateway", "HIGH"),
             _finding("h29", "symptom", "Service", "HIGH")],
            [_case("hc-10", ["h28", "h29"], ["cause"],
                   "A downstream symptom has more graph neighbours than the source.")],
            ["held_out", "high_degree_symptom", "degree_confound"]
        ),
        _scenario(
            "HOLD-11-MISSING-CAUSAL-OBSERVATION",
            [_resource("source", "Service"), _resource("dependent", "Service"),
             _resource("isolated", "Service")],
            [_edge("source", "Service", "dependent", "Service", "depends_on")],
            [_finding("h30", "dependent", "Service", "CRITICAL"),
             _finding("h31", "isolated", "Service", "HIGH")],
            [_case("hc-11", ["h30"], ["dependent"],
                   "The initiating resource has no finding; only the dependent resource is observable."),
             _case("hc-12", ["h31"], ["isolated"],
                   "An unrelated isolated finding forms its own diagnosis.")],
            ["held_out", "missing_root_telemetry", "unobservable_root"]
        ),
        _scenario(
            "HOLD-12-HEALTHY-NEGATIVE-CONTROL",
            [_resource("healthy-api", "APIGateway"), _resource("healthy-db", "Database")],
            [_edge("healthy-api", "APIGateway", "healthy-db", "Database", "depends_on")],
            [], [],
            ["held_out", "negative_control", "no_findings"]
        ),
    ]
    return deepcopy(scenarios)
