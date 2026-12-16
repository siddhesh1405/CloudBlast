"""Write reproducible synthetic-impact and live-evidence research results."""

import argparse
import json
from pathlib import Path

from evaluation.impact_evaluator import run_impact_evaluation
from evaluation.live_evidence_audit import audit_report_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-report", default="monitoring/reports/latest_live_bundle.json",
        help="Saved AWS scan JSON to audit; the audit performs no AWS calls.")
    parser.add_argument("--output", default="monitoring/reports/research/latest_research_evaluation.json")
    args = parser.parse_args()
    live_path = Path(args.live_report)
    live_audit = audit_report_file(live_path) if live_path.exists() else None
    result = {"schema_version": 1,
        "title": "CloudBlast Dependency-Aware Impact Analysis Research Evaluation",
        "research_question": "What may be the measurable impact of integrating a comprehensive dependency-aware impact analysis framework on the assessment of security and reliability implications of changes, failures, and security incidents in AWS environments?",
        "evaluation_design": {
            "primary_comparison": "Dependency-aware bounded graph traversal versus one-hop direct-neighbour analysis.",
            "synthetic_ground_truth": "Independent typed target-resource and relationship/direction path labels.",
            "live_case_study": "Read-only audit of a saved AWS scan; it checks collection completeness and evidence provenance without treating paths as confirmed service impact.",
            "evidence_separation": ["synthetic_labelled_evaluation", "observed_aws_control_plane_report", "derived_or_inferred_topology_candidate"],
        },
        "synthetic_impact_evaluation": run_impact_evaluation(),
        "live_evidence_audit": live_audit,
        "limitations": [
            "Synthetic fixtures measure agreement with manually authored topology labels, not real incident outcomes.",
            "The direct-neighbour comparator is a simple internal baseline, not a commercial or academic external tool.",
            "Live AWS scans are point-in-time, limited to selected regions and enabled supported collectors.",
            "No application telemetry or independent incident ground truth is currently used to confirm runtime dependencies, causality, or service impact.",
        ]}
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    temporary.replace(destination)
    metrics = result["synthetic_impact_evaluation"]["research_question_measurements"]
    print(f"Research evaluation saved: {destination.resolve()}")
    print(f"Paired scenarios: {len(metrics['scenario_level_comparisons'])}")
    print(f"Dependency-aware recall: {metrics['dependency_aware_resource_metrics']['recall']:.4f}")
    print(f"Direct-neighbour recall: {metrics['direct_neighbour_baseline_resource_metrics']['recall']:.4f}")
    print(f"Recall delta: {metrics['recall_delta_dependency_aware_minus_baseline']:+.4f}")
    if live_audit:
        print(f"Live report status: {live_audit['collection_status']} ({live_audit['totals']['region_count']} region(s), {live_audit['totals']['finding_count']} finding(s))")
    else:
        print("Live report status: unavailable (no saved live report found)")


if __name__ == "__main__":
    main()
