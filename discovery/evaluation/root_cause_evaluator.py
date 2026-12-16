"""Evaluate legacy and dependency-evidence root-cause rankings offline."""
from datetime import datetime, timezone
from time import perf_counter

from diagnosis.root_cause_analyzer import analyse_root_causes
from evaluation.root_cause_dataset import build_root_cause_scenarios

SCHEMA_VERSION = 2
ENGINE_NAME = "CloudBlast Explainable Root Cause Evaluation Engine"


def _validate_scenario(scenario):
    if not isinstance(scenario, dict) or not scenario.get("scenario_id"):
        raise ValueError("Each scenario must be a dictionary with scenario_id.")
    graph = scenario.get("dependency_map")
    if not isinstance(graph, dict) or not isinstance(graph.get("resources"), list):
        raise ValueError("Scenario dependency_map must contain resources.")
    if not isinstance(graph.get("dependencies"), list):
        raise ValueError("Scenario dependency_map must contain dependencies.")
    if not isinstance(scenario.get("findings"), list):
        raise ValueError("Scenario findings must be a list.")
    if not isinstance(scenario.get("cases"), list):
        raise ValueError("Scenario cases must be a list.")
    finding_ids = [item.get("finding_id") for item in scenario["findings"]]
    if any(not item for item in finding_ids) or len(set(finding_ids)) != len(finding_ids):
        raise ValueError("Finding IDs must be present and unique.")
    case_ids = [item.get("case_id") for item in scenario["cases"]]
    if any(not item for item in case_ids) or len(set(case_ids)) != len(case_ids):
        raise ValueError("Case IDs must be present and unique.")
    known = set(finding_ids)
    for case in scenario["cases"]:
        ids = case.get("finding_ids")
        roots = case.get("expected_root_resource_ids")
        if not isinstance(ids, list) or not ids or not set(ids).issubset(known):
            raise ValueError("Each labelled case must reference known finding IDs.")
        if not isinstance(roots, list) or not roots:
            raise ValueError("Each labelled case must have expected root IDs.")


def _candidate_ids(diagnosis):
    return [
        item.get("resource_id")
        for item in diagnosis.get("root_cause_candidates", [])
        if item.get("resource_id")
    ]


def _severity_only_order(finding_ids, findings):
    """Baseline: rank finding-bearing resources by highest severity only."""
    weights = {"CRITICAL": 100, "HIGH": 70, "MEDIUM": 40, "LOW": 20, "INFO": 5}
    grouped = {}
    for finding in findings:
        if finding.get("finding_id") not in finding_ids:
            continue
        rid = finding.get("resource_id")
        severity = str(finding.get("severity", "INFO")).upper()
        grouped.setdefault(rid, []).append(weights.get(severity, 0))
    return sorted(grouped, key=lambda rid: (-max(grouped[rid]), str(rid)))


def _rank_stats(ranked_ids, expected_ids):
    expected = set(expected_ids)
    ranks = [index + 1 for index, rid in enumerate(ranked_ids) if rid in expected]
    first_rank = min(ranks) if ranks else None
    found_at_3 = len(set(ranked_ids[:3]) & expected)
    return {
        "top_1": bool(first_rank == 1),
        "top_3": bool(first_rank is not None and first_rank <= 3),
        "reciprocal_rank": round(1.0 / first_rank, 4) if first_rank else 0.0,
        "expected_root_count": len(expected),
        "expected_roots_found_at_3": found_at_3,
        "expected_root_recall_at_3": round(found_at_3 / len(expected), 4) if expected else 0.0,
        "first_relevant_rank": first_rank,
    }


def _find_diagnosis(diagnoses, finding_ids):
    wanted = set(finding_ids)
    for diagnosis in diagnoses:
        observed = {
            item.get("finding_id")
            for item in diagnosis.get("evidence", [])
            if item.get("finding_id")
        }
        if wanted.issubset(observed):
            return diagnosis
    return None


def _aggregate(prefix, stats, case_count, expected_root_count):
    top1 = sum(item["top_1"] for item in stats)
    top3 = sum(item["top_3"] for item in stats)
    reciprocal = sum(item["reciprocal_rank"] for item in stats)
    found = sum(item["expected_roots_found_at_3"] for item in stats)
    return {
        f"{prefix}_top_1_accuracy": round(top1 / case_count, 4),
        f"{prefix}_top_3_accuracy": round(top3 / case_count, 4),
        f"{prefix}_mrr": round(reciprocal / case_count, 4),
        f"{prefix}_expected_root_recall_at_3": (
            round(found / expected_root_count, 4) if expected_root_count else 0.0
        ),
    }


def run_root_cause_evaluation(scenarios=None):
    """Compare legacy, improved and severity-only rankings on identical labels."""
    scenarios = build_root_cause_scenarios() if scenarios is None else scenarios
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Scenarios must be a non-empty list.")
    ids = [item.get("scenario_id") for item in scenarios if isinstance(item, dict)]
    if len(ids) != len(scenarios) or len(set(ids)) != len(ids):
        raise ValueError("Scenario IDs must be present and unique.")

    case_results, scenario_results = [], []
    all_stats = {"legacy": [], "improved": [], "baseline": []}
    group_matches = {"legacy": 0, "improved": 0}
    total_cases = total_findings = expected_root_total = 0
    timing = {"legacy": [], "improved": []}

    for scenario in scenarios:
        _validate_scenario(scenario)
        total_findings += len(scenario["findings"])
        report_by_strategy = {}

        for strategy in ("legacy", "dependency_evidence"):
            started = perf_counter()
            report_by_strategy[strategy] = analyse_root_causes(
                scenario["dependency_map"],
                {"findings": scenario["findings"]},
                ranking_strategy=strategy,
            )
            timing[strategy if strategy == "legacy" else "improved"].append(
                perf_counter() - started
            )

        diagnoses_by_strategy = {
            "legacy": report_by_strategy["legacy"].get("diagnoses", []),
            "improved": report_by_strategy["dependency_evidence"].get("diagnoses", []),
        }
        used = {"legacy": set(), "improved": set()}
        scenario_cases = []

        for case in scenario["cases"]:
            finding_ids = set(case["finding_ids"])
            expected = case["expected_root_resource_ids"]
            selected = {}

            for key in ("legacy", "improved"):
                diagnosis = _find_diagnosis(diagnoses_by_strategy[key], finding_ids)
                if diagnosis is not None:
                    used[key].add(id(diagnosis))
                    group_matches[key] += 1
                    ranked = _candidate_ids(diagnosis)
                    confidence = diagnosis.get("confidence", {}).get("level")
                    explanations = [
                        {
                            "resource_id": candidate.get("resource_id"),
                            "score": candidate.get("score"),
                            "score_breakdown": candidate.get("score_breakdown", {}),
                            "ranking_explanation": candidate.get("ranking_explanation", []),
                        }
                        for candidate in diagnosis.get("root_cause_candidates", [])
                    ]
                else:
                    ranked, confidence, explanations = [], None, []
                stats = _rank_stats(ranked, expected)
                selected[key] = {
                    "diagnosis_found": diagnosis is not None,
                    "ranked_candidate_ids": ranked,
                    "confidence": confidence,
                    "candidate_explanations": explanations,
                    **stats,
                }
                all_stats[key].append(stats)

            baseline_ranked = _severity_only_order(finding_ids, scenario["findings"])
            baseline_stats = _rank_stats(baseline_ranked, expected)
            all_stats["baseline"].append(baseline_stats)
            expected_root_total += len(set(expected))
            total_cases += 1

            result = {
                "scenario_id": scenario["scenario_id"],
                "case_id": case["case_id"],
                "finding_ids": sorted(finding_ids),
                "expected_root_resource_ids": sorted(expected),
                "legacy_cloudblast": selected["legacy"],
                "cloudblast": selected["legacy"],
                "improved_cloudblast": selected["improved"],
                "severity_only_baseline": {
                    "ranked_candidate_ids": baseline_ranked,
                    **baseline_stats,
                },
                "rationale": case.get("rationale", ""),
            }
            case_results.append(result)
            scenario_cases.append(result)

        scenario_results.append({
            "scenario_id": scenario["scenario_id"],
            "tags": scenario.get("tags", []),
            "finding_count": len(scenario["findings"]),
            "diagnosis_count": len(diagnoses_by_strategy["legacy"]),
            "legacy_diagnosis_count": len(diagnoses_by_strategy["legacy"]),
            "improved_diagnosis_count": len(diagnoses_by_strategy["improved"]),
            "labelled_case_count": len(scenario["cases"]),
            "cases": scenario_cases,
        })

    if total_cases == 0:
        raise ValueError("Evaluation dataset must contain at least one labelled case.")

    metrics = {}
    metrics.update(_aggregate("legacy_cloudblast", all_stats["legacy"],
                              total_cases, expected_root_total))
    metrics.update(_aggregate("improved_cloudblast", all_stats["improved"],
                              total_cases, expected_root_total))
    metrics.update(_aggregate("severity_only", all_stats["baseline"],
                              total_cases, expected_root_total))
    # Backward-compatible aliases: "cloudblast" continues to mean the
    # original legacy algorithm, while improved metrics are explicit.
    metrics["cloudblast_top_1_accuracy"] = metrics["legacy_cloudblast_top_1_accuracy"]
    metrics["cloudblast_top_3_accuracy"] = metrics["legacy_cloudblast_top_3_accuracy"]
    metrics["cloudblast_mrr"] = metrics["legacy_cloudblast_mrr"]
    metrics["cloudblast_expected_root_recall_at_3"] = (
        metrics["legacy_cloudblast_expected_root_recall_at_3"]
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": ENGINE_NAME,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "synthetic_offline_root_cause_evaluation",
        "aws_api_calls": False,
        "aws_modifications": False,
        "self_healing_executed": False,
        "scenario_count": len(scenarios),
        "labelled_case_count": total_cases,
        "finding_count": total_findings,
        "diagnosis_group_match_rates": {
            key: round(value / total_cases, 4)
            for key, value in group_matches.items()
        },
        "diagnosis_group_match_rate": round(
            group_matches["legacy"] / total_cases, 4
        ),
        "metrics": metrics,
        "timing": {
            "legacy_total_seconds": round(sum(timing["legacy"]), 8),
            "improved_total_seconds": round(sum(timing["improved"]), 8),
            "note": "Local synthetic microbenchmark; not a cloud-scale performance result.",
        },
        "ranking_methodology": {
            "legacy": "Original severity + finding-count + undirected-degree heuristic.",
            "improved": (
                "Severity (15% scaled contribution), directed downstream finding "
                "support with distance discount, upstream symptom-position penalty, "
                "and modest repeated-observation corroboration."
            ),
            "directional_relationships": {
                "causes": "source_to_target",
                "propagates_to": "source_to_target",
                "depends_on": "source_to_target",
            },
            "unknown_relationships": (
                "Ignored for causal-flow scoring. Undirected connectivity remains "
                "available for grouping findings, but is not treated as causal evidence."
            ),
            "score_interpretation": (
                "Deterministic heuristic scores used for ranking, not probabilities "
                "or calibrated confidence values."
            ),
        },
        "dataset": {
            "scenario_ids": [item["scenario_id"] for item in scenarios],
            "tags": sorted({tag for item in scenarios for tag in item.get("tags", [])}),
            "ground_truth_basis": (
                "Injected root resource IDs are explicit synthetic labels. The "
                "analyzers receive graph topology and findings, not the labels."
            ),
        },
        "scenario_results": scenario_results,
        "case_results": case_results,
        "interpretation_notes": [
            "Synthetic labels measure ranking agreement on controlled scenarios, not real-world causal accuracy.",
            "The analyzer ranks finding-bearing resources; it cannot nominate an unobserved resource with no finding.",
            "A connected component with multiple injected roots is a multi-relevant-root ranking case.",
            "The improved method uses direction only for explicitly configured causal relationship types.",
            "Production relationship semantics must be validated before enabling additional directional mappings.",
            "Scores are heuristic and confidence labels are not calibrated probabilities.",
            "The evaluation dataset is small and must be expanded to reduce overfitting risk.",
        ],
    }
