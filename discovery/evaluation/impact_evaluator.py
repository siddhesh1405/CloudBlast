"""Compare graph impact paths with independently authored synthetic labels."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from time import perf_counter

from dependency_graph import DependencyGraph
from resource_discovery import find_direct_dependencies
from evaluation.metrics import classification_metrics
from evaluation.impact_dataset import build_impact_scenarios

SCHEMA_VERSION = 2
ENGINE_NAME = "CloudBlast Dependency Impact Evaluation Engine"


def _validate_scenario(scenario):
    if not isinstance(scenario, dict) or not scenario.get("scenario_id"):
        raise ValueError("Each impact scenario must be an object with a scenario_id.")
    if scenario.get("synthetic") is not True:
        raise ValueError("Impact evaluation accepts explicitly synthetic scenarios only.")
    if not scenario.get("scenario_type") or not scenario.get("event_type"):
        raise ValueError("Scenario must specify scenario_type and event_type.")
    graph = DependencyGraph(scenario.get("dependency_map"))
    roots = scenario.get("root_resource_ids")
    expected_paths = scenario.get("expected_paths")
    expected_ids = scenario.get("expected_impacts")
    if not isinstance(roots, list) or not roots:
        raise ValueError("Scenario must contain at least one root resource.")
    if not isinstance(expected_paths, dict) or set(roots) != set(expected_paths):
        raise ValueError("Each root must have an independently specified expected_paths list.")
    if not isinstance(expected_ids, dict) or set(roots) != set(expected_ids):
        raise ValueError("Each root must have an expected impact ID set.")
    for root in roots:
        root_nodes = [node for (kind, rid), node in graph.nodes.items() if rid == root]
        if len(root_nodes) != 1:
            raise ValueError(f"Scenario root must resolve to one typed graph resource: {root}.")
        if not isinstance(expected_paths[root], list):
            raise ValueError("expected_paths values must be lists.")
        expected_targets = set()
        for path in expected_paths[root]:
            if not isinstance(path, dict) or not path.get("target_resource_id") or not path.get("target_resource_type"):
                raise ValueError("Expected paths must identify typed target resources.")
            if not isinstance(path.get("steps"), list) or not path["steps"]:
                raise ValueError("Every expected path must contain at least one step.")
            if any(not step.get("relationship") or step.get("direction") not in {"source_to_target", "target_to_source"}
                   for step in path["steps"]):
                raise ValueError("Expected path steps require relationship and traversal direction.")
            resource_path = path.get("resource_path")
            root_type = root_nodes[0]["type"]
            if not isinstance(resource_path, list) or len(resource_path) != len(path["steps"]) + 1:
                raise ValueError("Each expected path requires a typed resource_path with one more node than steps.")
            typed_path = [(item.get("resource_type"), item.get("resource_id")) for item in resource_path]
            if typed_path[0] != (root_type, root) or typed_path[-1] != (path["target_resource_type"], path["target_resource_id"]):
                raise ValueError("Expected path resource_path must start at its root and end at its declared target.")
            if any(node not in graph.nodes for node in typed_path):
                raise ValueError("Expected path references a resource missing from its graph fixture.")
            for index, step in enumerate(path["steps"]):
                previous, following = typed_path[index], typed_path[index + 1]
                found = any(edge.get("relationship") == step["relationship"] and
                    ((step["direction"] == "source_to_target" and
                      (edge.get("source_type"), edge.get("source")) == previous and
                      (edge.get("target_type"), edge.get("target")) == following) or
                     (step["direction"] == "target_to_source" and
                      (edge.get("target_type"), edge.get("target")) == previous and
                      (edge.get("source_type"), edge.get("source")) == following))
                    for edge in scenario["dependency_map"]["dependencies"])
                if not found:
                    raise ValueError("Expected path step is not supported by its declared fixture edge.")
            expected_targets.add(path["target_resource_id"])
        if expected_targets != set(expected_ids[root]):
            raise ValueError("expected_impacts must match targets in independently specified expected_paths.")
    return graph


def _canonical_path(path, root):
    current = (root["type"], root["id"])
    nodes = [current]
    for step in path["path"]:
        if step["traversal_direction"] == "source_to_target":
            current = (step["target_type"], step["target"])
        else:
            current = (step["source_type"], step["source"])
        nodes.append(current)
    return (path["resource_type"], path["resource_id"],
            tuple((step["relationship"], step["traversal_direction"]) for step in path["path"]), tuple(nodes))


def _expected_path(path):
    return (path["target_resource_type"], path["target_resource_id"],
            tuple((step["relationship"], step["direction"]) for step in path["steps"]),
            tuple((node["resource_type"], node["resource_id"]) for node in path["resource_path"]))


def _path_json(path):
    return {"target_resource_type": path[0], "target_resource_id": path[1],
            "steps": [{"relationship": relation, "direction": direction}
                      for relation, direction in path[2]],
            "resource_path": [{"resource_type": kind, "resource_id": rid} for kind, rid in path[3]]}


def _typed_ids(paths):
    return {(path[0], path[1]) for path in paths}


def _evaluate_root(graph, root_id, expected_ids, expected_paths, scenario_type):
    root_resource = next(node for (_kind, rid), node in graph.nodes.items() if rid == root_id)
    started = perf_counter()
    actual_paths = graph.possible_impact_paths(root_resource["type"], root_id,
                                              scenario_type=scenario_type)
    path_seconds = perf_counter() - started

    baseline_started = perf_counter()
    baseline = find_direct_dependencies({"resources": list(graph.nodes.values()), "dependencies": graph.edges}, root_id)
    baseline_seconds = perf_counter() - baseline_started

    expected_path_set = {_expected_path(path) for path in expected_paths}
    observed_path_set = {_canonical_path(path, root_resource) for path in actual_paths}
    expected_resource_set = {(path["target_resource_type"], path["target_resource_id"]) for path in expected_paths}
    observed_resource_set = {(path["resource_type"], path["resource_id"]) for path in actual_paths}
    baseline_set = {(item.get("resource_type"), item.get("resource_id")) for item in baseline
                    if item.get("resource_type") and item.get("resource_id")}
    resource_tp = len(expected_resource_set & observed_resource_set)
    resource_fp = len(observed_resource_set - expected_resource_set)
    resource_fn = len(expected_resource_set - observed_resource_set)
    path_tp = len(expected_path_set & observed_path_set)
    path_fp = len(observed_path_set - expected_path_set)
    path_fn = len(expected_path_set - observed_path_set)
    base_tp = len(expected_resource_set & baseline_set)
    base_fp = len(baseline_set - expected_resource_set)
    base_fn = len(expected_resource_set - baseline_set)
    uncertain = [path for path in actual_paths if path["has_uncertain_edges"]]
    return {
        "root_resource_id": root_id,
        "root_resource_type": root_resource["type"],
        "scenario_type": scenario_type,
        "expected_impact_resource_ids": sorted(rid for _kind, rid in expected_resource_set),
        "observed_impact_resource_ids": sorted(rid for _kind, rid in observed_resource_set),
        "false_positive_resource_ids": sorted(rid for _kind, rid in observed_resource_set - expected_resource_set),
        "false_negative_resource_ids": sorted(rid for _kind, rid in expected_resource_set - observed_resource_set),
        "expected_paths": [_path_json(path) for path in sorted(expected_path_set)],
        "observed_paths": [_path_json(path) for path in sorted(observed_path_set)],
        "false_positive_paths": [_path_json(path) for path in sorted(observed_path_set - expected_path_set)],
        "false_negative_paths": [_path_json(path) for path in sorted(expected_path_set - observed_path_set)],
        "uncertain_observed_paths": uncertain,
        "resource_metrics": classification_metrics(resource_tp, resource_fp, resource_fn),
        "path_metrics": classification_metrics(path_tp, path_fp, path_fn),
        "direct_neighbour_baseline_ids": sorted(rid for _kind, rid in baseline_set),
        "direct_neighbour_baseline_metrics": classification_metrics(base_tp, base_fp, base_fn),
        "dependency_aware_vs_baseline": {
            "additional_candidate_resources": sorted(rid for _kind, rid in observed_resource_set - baseline_set),
            "additional_expected_resources_recovered": len((observed_resource_set - baseline_set) & expected_resource_set),
            "dependency_aware_resource_recall_delta": round(
                classification_metrics(resource_tp, resource_fp, resource_fn)["recall"] -
                classification_metrics(base_tp, base_fp, base_fn)["recall"], 4),
            "dependency_aware_resource_f1_delta": round(
                classification_metrics(resource_tp, resource_fp, resource_fn)["f1_score"] -
                classification_metrics(base_tp, base_fp, base_fn)["f1_score"], 4),
        },
        "exact_resource_match": expected_resource_set == observed_resource_set,
        "exact_path_match": expected_path_set == observed_path_set,
        "path_based_indirect_resource_count": len(observed_resource_set - baseline_set),
        "timing_seconds": {"path_based": round(path_seconds, 8), "direct_neighbour_baseline": round(baseline_seconds, 8)},
    }


def run_impact_evaluation(scenarios=None):
    """Evaluate the production graph query against separately written labels.

    Runs only on supplied synthetic dependency maps. It creates no AWS session.
    """
    scenarios = build_impact_scenarios() if scenarios is None else scenarios
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Impact scenarios must be a non-empty list.")
    scenario_ids = [item.get("scenario_id") for item in scenarios if isinstance(item, dict)]
    if len(scenario_ids) != len(scenarios) or len(set(scenario_ids)) != len(scenario_ids):
        raise ValueError("Impact scenario IDs must be present and unique.")

    results = []
    resource_tp = resource_fp = resource_fn = 0
    path_tp = path_fp = path_fn = 0
    base_tp = base_fp = base_fn = 0
    exact_resource = exact_path = roots_evaluated = 0
    tag_counts = Counter()
    for scenario in scenarios:
        graph = _validate_scenario(scenario)
        roots = [_evaluate_root(graph, root_id, scenario["expected_impacts"][root_id],
                                scenario["expected_paths"][root_id], scenario["scenario_type"])
                 for root_id in scenario["root_resource_ids"]]
        for root in roots:
            metrics = root["resource_metrics"]
            resource_tp += metrics["true_positive"]; resource_fp += metrics["false_positive"]; resource_fn += metrics["false_negative"]
            metrics = root["path_metrics"]
            path_tp += metrics["true_positive"]; path_fp += metrics["false_positive"]; path_fn += metrics["false_negative"]
            metrics = root["direct_neighbour_baseline_metrics"]
            base_tp += metrics["true_positive"]; base_fp += metrics["false_positive"]; base_fn += metrics["false_negative"]
            exact_resource += int(root["exact_resource_match"]); exact_path += int(root["exact_path_match"]); roots_evaluated += 1
        tags = scenario.get("tags", [])
        tag_counts.update(tags)
        results.append({"scenario_id": scenario["scenario_id"], "scenario_type": scenario["scenario_type"],
            "event_type": scenario["event_type"], "synthetic": True,
            "target_resources": scenario["target_resources"], "assumptions": scenario["assumptions"],
            "graph_validation": graph.validation_report(),
            "tags": tags, "root_count": len(roots), "exact_resource_matches": sum(r["exact_resource_match"] for r in roots),
            "exact_path_matches": sum(r["exact_path_match"] for r in roots), "root_results": roots})

    scenario_manifest = [{"scenario_id": item["scenario_id"],
        "dependency_map": item["dependency_map"],
        "root_resource_ids": item["root_resource_ids"],
        "expected_paths": item["expected_paths"],
        "expected_impacts": item["expected_impacts"]} for item in scenarios]
    dataset_hash = hashlib.sha256(json.dumps(scenario_manifest, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    dependency_metrics = classification_metrics(resource_tp, resource_fp, resource_fn)
    baseline_metrics = classification_metrics(base_tp, base_fp, base_fn)
    dependency_aware_indirect = sum(
        len(set(root["observed_impact_resource_ids"]) - set(root["direct_neighbour_baseline_ids"]))
        for result in results for root in result["root_results"])
    return {
        "schema_version": SCHEMA_VERSION, "engine": ENGINE_NAME,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "synthetic_offline_independent_impact_evaluation",
        "aws_api_calls": False, "aws_modifications": False, "self_healing_executed": False,
        "scenario_count": len(results), "root_evaluation_count": roots_evaluated,
        "reproducibility": {"python_engine": ENGINE_NAME,
            "dataset_sha256": dataset_hash,
            "scenario_ids": [item["scenario_id"] for item in results],
            "evaluation_scope": "Deterministic offline fixture evaluation; no AWS API calls or modifications."},
        "research_question_measurements": {
            "comparison": "dependency-aware bounded graph traversal versus one-hop direct-neighbour analysis",
            "dependency_aware_resource_metrics": dependency_metrics,
            "direct_neighbour_baseline_resource_metrics": baseline_metrics,
            "recall_delta_dependency_aware_minus_baseline": round(dependency_metrics["recall"] - baseline_metrics["recall"], 4),
            "f1_delta_dependency_aware_minus_baseline": round(dependency_metrics["f1_score"] - baseline_metrics["f1_score"], 4),
            "indirect_candidate_resource_count": dependency_aware_indirect,
            "scenario_level_comparisons": [{"scenario_id": result["scenario_id"],
                "root_resource_id": root["root_resource_id"],
                "dependency_aware": root["resource_metrics"],
                "direct_neighbour_baseline": root["direct_neighbour_baseline_metrics"],
                "additional_candidates": root["dependency_aware_vs_baseline"]["additional_candidate_resources"]}
                for result in results for root in result["root_results"]],
        },
        "metrics": {
            "resource_micro": classification_metrics(resource_tp, resource_fp, resource_fn),
            "path_micro": classification_metrics(path_tp, path_fp, path_fn),
            "direct_neighbour_baseline_micro": classification_metrics(base_tp, base_fp, base_fn),
            "resource_exact_match_rate": round(exact_resource / roots_evaluated, 4) if roots_evaluated else 0.0,
            "path_exact_match_rate": round(exact_path / roots_evaluated, 4) if roots_evaluated else 0.0,
        },
        "dataset": {"scenario_ids": [item["scenario_id"] for item in results],
            "scenario_types": sorted({item["scenario_type"] for item in results}),
            "tag_counts": dict(sorted(tag_counts.items())),
            "ground_truth_basis": "Expected typed targets and relationship/direction paths are separately authored in evaluation/impact_dataset.py; they are not generated from the graph engine's output or traversal rules."},
        "zero_denominator_convention": "Precision, recall, and F1 are 0.0 when the relevant denominator is zero.",
        "scenario_results": results,
        "interpretation_notes": [
            "All cases are synthetic/hypothetical and do not represent live AWS events or production accuracy.",
            "The path engine emits possible topology paths; exact path agreement measures implementation agreement with manual fixture labels only.",
            "A direct-neighbour baseline is a one-hop undirected lookup, included as a simple reproducible baseline, not an external-tool comparison.",
            "Uncertain fixture edges remain possible paths and are separately listed; they do not become confirmed impact.",
            "Execution times are local Python microbenchmarks, not cloud-scale performance measurements.",
        ],
    }
