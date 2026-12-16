"""Evaluate root-cause ranking on a separate held-out synthetic dataset.

The dataset is separate from the Batch 11/12 reference scenarios and is not
used to tune ranking weights. Results remain synthetic topology experiments.
"""
from collections import Counter
from datetime import datetime, timezone

from evaluation.root_cause_dataset import build_root_cause_scenarios
from evaluation.root_cause_evaluator import run_root_cause_evaluation
from evaluation.held_out_root_cause_dataset import build_held_out_root_cause_scenarios

ENGINE_NAME = "CloudBlast Held-Out Root-Cause Generalisation Evaluator"
SCHEMA_VERSION = 1


def _validate_held_out_scenarios(scenarios):
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Held-out scenarios must be a non-empty list.")

    ids = []
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise ValueError("Each held-out scenario must be a dictionary.")
        scenario_id = scenario.get("scenario_id")
        if not scenario_id:
            raise ValueError("Each held-out scenario must have scenario_id.")
        if scenario.get("split") != "held_out":
            raise ValueError("Every scenario must be explicitly marked held_out.")
        ids.append(scenario_id)

        graph = scenario.get("dependency_map")
        if not isinstance(graph, dict):
            raise ValueError("Each scenario must contain dependency_map.")
        resources = graph.get("resources")
        edges = graph.get("dependencies")
        findings = scenario.get("findings")
        cases = scenario.get("cases")
        if not isinstance(resources, list) or not isinstance(edges, list):
            raise ValueError("Dependency map must contain resource and dependency lists.")
        if not isinstance(findings, list) or not isinstance(cases, list):
            raise ValueError("Each scenario must contain findings and cases.")

        resource_keys = {
            (item.get("type"), item.get("id"))
            for item in resources if item.get("type") and item.get("id")
        }
        finding_ids = [item.get("finding_id") for item in findings]
        if any(not item for item in finding_ids) or len(set(finding_ids)) != len(finding_ids):
            raise ValueError("Finding IDs must be present and unique within a scenario.")
        finding_by_id = {item["finding_id"]: item for item in findings}

        case_ids = [item.get("case_id") for item in cases]
        if any(not item for item in case_ids) or len(set(case_ids)) != len(case_ids):
            raise ValueError("Case IDs must be present and unique within a scenario.")
        for case in cases:
            case_finding_ids = case.get("finding_ids")
            roots = case.get("expected_root_resource_ids")
            if not isinstance(case_finding_ids, list) or not case_finding_ids:
                raise ValueError("Each labelled case must reference findings.")
            if not set(case_finding_ids).issubset(finding_by_id):
                raise ValueError("A labelled case references an unknown finding.")
            if not isinstance(roots, list) or not roots:
                raise ValueError("Each labelled case must have expected root IDs.")
            case_resources = {
                (finding_by_id[fid].get("resource_type"),
                 finding_by_id[fid].get("resource_id"))
                for fid in case_finding_ids
            }
            for root_id in roots:
                if not any(rid == root_id for _, rid in case_resources):
                    raise ValueError(
                        "Expected root must be observable as a finding-bearing "
                        "resource in its labelled case."
                    )
            if not case_resources.issubset(resource_keys):
                raise ValueError("Every finding-bearing resource must exist in the graph.")

    if len(set(ids)) != len(ids):
        raise ValueError("Held-out scenario IDs must be unique.")

    reference_ids = {
        item["scenario_id"] for item in build_root_cause_scenarios()
    }
    overlap = reference_ids.intersection(ids)
    if overlap:
        raise ValueError(
            "Held-out scenario IDs overlap the reference dataset: "
            + ", ".join(sorted(overlap))
        )


def run_generalization_evaluation(scenarios=None):
    """Run legacy, improved and severity-only ranking on held-out scenarios."""
    scenarios = (
        build_held_out_root_cause_scenarios()
        if scenarios is None else scenarios
    )
    _validate_held_out_scenarios(scenarios)

    # Existing evaluator executes the exact same diagnosis and baseline methods
    # as Batch 12, avoiding a second implementation of ranking metrics.
    report = run_root_cause_evaluation(scenarios=scenarios)
    tag_counts = Counter(
        tag for scenario in scenarios for tag in scenario.get("tags", [])
    )
    report.update({
        "schema_version": SCHEMA_VERSION,
        "engine": ENGINE_NAME,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evaluation_protocol": {
            "dataset_split": "held_out",
            "separate_from_reference_dataset": True,
            "ranking_weights_tuned_on_this_dataset": False,
            "reference_dataset": "Batch 11/12 root_cause_dataset.py",
            "purpose": (
                "Assess generalisation of the frozen Batch 12 ranking strategies "
                "on separate synthetic topologies and evidence conditions."
            ),
            "label_basis": (
                "Expected roots are injected fault labels in controlled synthetic "
                "graphs. These are not independently observed production causes."
            ),
        },
        "dataset": {
            **report["dataset"],
            "scenario_ids": [item["scenario_id"] for item in scenarios],
            "tag_counts": dict(sorted(tag_counts.items())),
            "scenario_split": "held_out",
            "scenario_count_including_negative_controls": len(scenarios),
        },
        "interpretation_notes": report.get("interpretation_notes", []) + [
            "Held-out means separate from the reference scenarios; it is not a blinded external benchmark.",
            "Synthetic topologies and labels do not establish accuracy on live AWS environments.",
            "The analyzer can only rank finding-bearing resources; it cannot identify a root with no observed finding.",
            "Unknown relationship types are not used as directed causal evidence.",
            "A result on this dataset should be reported alongside scenario counts and limitations, not as a production accuracy claim.",
        ],
    })
    report["mode"] = "synthetic_offline_held_out_root_cause_generalisation"
    report["held_out"] = True
    return report
