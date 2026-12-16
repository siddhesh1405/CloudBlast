"""One report-producing, read-only CloudBlast pipeline used by demo and AWS runs."""
from datetime import datetime, timedelta, timezone
from detection.detection_engine import run_detection
from diagnosis.live_diagnosis import analyse_live_state
from live_integration import inventory_to_dependency_map
from monitoring.live_monitoring import collect_live_signals
from monitoring.live_monitoring import signals_to_alerts
from dependency_graph import analyze_live_impacts

def run_pipeline(inventory, session, start_time=None, end_time=None, metric_thresholds=None):
    model = inventory_to_dependency_map(inventory)
    detection = run_detection(model)
    end_time = end_time or datetime.now(timezone.utc); start_time = start_time or end_time - timedelta(minutes=15)
    signals = (collect_live_signals(session, model, start_time, end_time,
                                   threshold_overrides=metric_thresholds) if session is not None
               else {"signals": [], "collection_errors": [], "collection_status": "not_requested"})
    diagnosis = analyse_live_state(model, detection, signals)
    alerts = signals_to_alerts(signals)
    impact_analysis = analyze_live_impacts(
        model, detection.get("findings", []) + alerts,
        monitoring=signals, audit=inventory)
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc), "mode": "read_only",
            "inventory": inventory, "dependency_map": model, "monitoring": signals, "alerts": alerts,
            "detection": detection, "diagnosis": diagnosis, "impact_analysis": impact_analysis,
            "scan_status": {"inventory": inventory.get("collection_status", "unknown"),
                            "monitoring": signals.get("collection_status", "unknown"),
                            "aws_api_mutations_performed": False}}
