"""Live-report augmentation for the existing explainable diagnosis engine."""
from diagnosis.root_cause_analyzer import analyse_root_causes
from monitoring.live_monitoring import signals_to_alerts


def analyse_live_state(dependency_map, detection_report, signal_report):
    """Combine existing findings and live alerts, then retain evidence provenance."""
    combined = dict(detection_report)
    combined["findings"] = list(detection_report.get("findings", [])) + signals_to_alerts(signal_report)
    report = analyse_root_causes(dependency_map, combined, ranking_strategy="dependency_evidence")
    report["live_signal_count"] = len(signal_report.get("signals", []))
    report["live_collection_errors"] = signal_report.get("collection_errors", [])
    graph_status = dependency_map.get("collection_status", "unknown")
    report["evidence_completeness"] = graph_status
    report["causality_note"] = "Findings are observed facts; ranked diagnosis candidates are inferences and do not prove causation."
    if graph_status != "complete":
        report["completeness_note"] = (
            "Inventory or graph collection is incomplete or unverified. Missing resources and edges may change candidate rankings; absence from this graph is not evidence of absence."
        )
        for diagnosis in report.get("diagnoses", []):
            diagnosis["confidence"].setdefault("limitations", []).append(
                "Inventory or dependency graph collection was incomplete; relationships may be missing."
            )
            diagnosis["impact_assessment"]["status"] = "partial_topology_only"
            diagnosis["impact_assessment"]["note"] += (
                " The graph is incomplete, so resources not shown may still be related."
            )
    else:
        report["completeness_note"] = "Inventory collection completed; diagnosis remains inferential and impact is not confirmed by topology alone."
    return report
