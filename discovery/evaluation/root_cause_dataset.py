"""Synthetic labelled scenarios for evaluating CloudBlast root-cause ranking.

Labels identify injected root resources for each connected finding group.
They are experimental ground truth, not claims of production causality.
"""
from copy import deepcopy


def _resource(resource_id, resource_type="TestResource"):
    return {"id": resource_id, "type": resource_type}


def _edge(source, target, relationship="depends_on",
          source_type="TestResource", target_type="TestResource"):
    return {
        "source": source, "source_type": source_type,
        "target": target, "target_type": target_type,
        "relationship": relationship,
    }


def _finding(fid, resource_id, severity="HIGH", code="SYNTHETIC_FAILURE",
             resource_type="TestResource"):
    return {
        "finding_id": fid, "resource_id": resource_id,
        "resource_type": resource_type, "severity": severity,
        "code": code, "title": f"Synthetic finding {fid}",
        "description": "Controlled synthetic evaluation finding.",
        "recommendation": "Investigate the injected fault.",
        "evidence": {"synthetic": True},
    }


def _case(case_id, finding_ids, expected_roots, rationale):
    return {
        "case_id": case_id,
        "finding_ids": list(finding_ids),
        "expected_root_resource_ids": list(expected_roots),
        "rationale": rationale,
    }


def _scenario(sid, resources, dependencies, findings, cases, tags):
    return {
        "scenario_id": sid,
        "dependency_map": {
            "resources": resources,
            "dependencies": dependencies,
        },
        "findings": findings,
        "cases": cases,
        "tags": tags,
    }


def build_root_cause_scenarios():
    scenarios = [
        _scenario(
            "RCA-01-SINGLE-ROOT-HIGH-SEVERITY",
            [_resource("root"), _resource("symptom-a"), _resource("symptom-b")],
            [_edge("root", "symptom-a"), _edge("symptom-a", "symptom-b")],
            [_finding("f01", "root", "CRITICAL"),
             _finding("f02", "symptom-a", "MEDIUM"),
             _finding("f03", "symptom-b", "LOW")],
            [_case("case-01", ["f01", "f02", "f03"], ["root"],
                   "One high-severity injected root with downstream symptoms.")],
            ["single_root", "cascading", "severity_signal"]
        ),
        _scenario(
            "RCA-02-ROOT-MULTIPLE-FINDINGS",
            [_resource("root"), _resource("symptom")],
            [_edge("root", "symptom")],
            [_finding("f04", "root", "HIGH"),
             _finding("f05", "root", "MEDIUM"),
             _finding("f06", "symptom", "LOW")],
            [_case("case-02", ["f04", "f05", "f06"], ["root"],
                   "Repeated evidence on one injected root.")],
            ["single_root", "multiple_findings"]
        ),
        _scenario(
            "RCA-03-COMPETING-SEVERITY",
            [_resource("root"), _resource("symptom-a"), _resource("symptom-b")],
            [_edge("root", "symptom-a"), _edge("root", "symptom-b")],
            [_finding("f07", "root", "HIGH"),
             _finding("f08", "symptom-a", "CRITICAL"),
             _finding("f09", "symptom-b", "MEDIUM")],
            [_case("case-03", ["f07", "f08", "f09"], ["root"],
                   "A downstream symptom has higher severity than the injected root.")],
            ["ambiguous_evidence", "competing_severity"]
        ),
        _scenario(
            "RCA-04-DEEP-CASCADE",
            [_resource("root"), _resource("level-1"), _resource("level-2"),
             _resource("level-3")],
            [_edge("root", "level-1"), _edge("level-1", "level-2"),
             _edge("level-2", "level-3")],
            [_finding("f10", "root", "HIGH"),
             _finding("f11", "level-2", "MEDIUM"),
             _finding("f12", "level-3", "LOW")],
            [_case("case-04", ["f10", "f11", "f12"], ["root"],
                   "Symptoms occur several dependency hops downstream.")],
            ["multi_level", "cascading"]
        ),
        _scenario(
            "RCA-05-TWO-DISCONNECTED-ROOTS",
            [_resource("root-a"), _resource("symptom-a"),
             _resource("root-b"), _resource("symptom-b")],
            [_edge("root-a", "symptom-a"), _edge("root-b", "symptom-b")],
            [_finding("f13", "root-a", "CRITICAL"),
             _finding("f14", "symptom-a", "LOW"),
             _finding("f15", "root-b", "HIGH"),
             _finding("f16", "symptom-b", "MEDIUM")],
            [
                _case("case-05a", ["f13", "f14"], ["root-a"],
                      "First independent injected failure."),
                _case("case-05b", ["f15", "f16"], ["root-b"],
                      "Second independent injected failure."),
            ],
            ["simultaneous_failures", "disconnected_components"]
        ),
        _scenario(
            "RCA-06-TWO-ROOTS-SHARED-DEPENDENCY",
            [_resource("root-a"), _resource("root-b"), _resource("shared"),
             _resource("leaf")],
            [_edge("root-a", "shared"), _edge("root-b", "shared"),
             _edge("shared", "leaf")],
            [_finding("f17", "root-a", "HIGH"),
             _finding("f18", "root-b", "HIGH"),
             _finding("f19", "shared", "MEDIUM"),
             _finding("f20", "leaf", "LOW")],
            [_case("case-06", ["f17", "f18", "f19", "f20"],
                   ["root-a", "root-b"],
                   "Two injected roots share a downstream dependency; both are valid.")],
            ["simultaneous_failures", "overlapping_paths", "ambiguous_evidence"]
        ),
        _scenario(
            "RCA-07-SYMPTOM-OUTRANKS-ROOT",
            [_resource("root"), _resource("symptom-a"), _resource("symptom-b")],
            [_edge("root", "symptom-a"), _edge("symptom-a", "symptom-b")],
            [_finding("f21", "root", "MEDIUM"),
             _finding("f22", "symptom-a", "CRITICAL"),
             _finding("f23", "symptom-b", "CRITICAL")],
            [_case("case-07", ["f21", "f22", "f23"], ["root"],
                   "Downstream resources have more severe observations.")],
            ["ambiguous_evidence", "severity_trap"]
        ),
        _scenario(
            "RCA-08-ROOT-NO-DIRECT-SYMPTOM",
            [_resource("root"), _resource("middle"), _resource("leaf")],
            [_edge("root", "middle"), _edge("middle", "leaf")],
            [_finding("f24", "root", "HIGH"),
             _finding("f25", "leaf", "MEDIUM")],
            [_case("case-08", ["f24", "f25"], ["root"],
                   "The observed symptom is separated by an unobserved intermediate resource.")],
            ["multi_level", "sparse_evidence"]
        ),
        _scenario(
            "RCA-09-HIGH-DEGREE-SYMPTOM",
            [_resource("root"), _resource("symptom"), _resource("peer-a"),
             _resource("peer-b"), _resource("peer-c")],
            [_edge("root", "symptom"), _edge("symptom", "peer-a"),
             _edge("symptom", "peer-b"), _edge("symptom", "peer-c")],
            [_finding("f26", "root", "HIGH"),
             _finding("f27", "symptom", "HIGH")],
            [_case("case-09", ["f26", "f27"], ["root"],
                   "A symptom node has higher graph degree than the injected root.")],
            ["ambiguous_evidence", "degree_tiebreak"]
        ),
        _scenario(
            "RCA-10-HEALTHY-NEGATIVE-CONTROL",
            [_resource("healthy-a"), _resource("healthy-b")],
            [_edge("healthy-a", "healthy-b")],
            [],
            [],
            ["negative_control", "no_findings"]
        ),
    ]
    return deepcopy(scenarios)
