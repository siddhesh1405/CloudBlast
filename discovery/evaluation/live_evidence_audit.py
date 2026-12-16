"""Read-only evidence audit for a saved CloudBlast AWS report."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def _walk(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def _inventory_resource_count(inventory):
    flat = inventory.get("resources")
    if isinstance(flat, list):
        return len(flat)
    excluded = {"collection_errors", "operation_status", "dependency_map", "resources"}
    return sum(len(value) for key, value in inventory.items()
        if key not in excluded and isinstance(value, list)
        and (not value or isinstance(value[0], dict)))
def audit_live_report(report, report_path=None):
    """Summarize live evidence and data-collection gaps without inferring impact."""
    if not isinstance(report, dict) or not isinstance(report.get("regions"), list):
        raise ValueError("Live report must contain a regions list.")
    regions = []
    resources = 0
    relationships = 0
    findings = 0
    evidence_sources = set()
    edge_evidence_classes = {"observed_configuration": 0, "derived": 0,
        "uncertain_or_unscored": 0, "missing_provenance": 0}
    errors = list(report.get("collection_errors") or [])
    for region in report["regions"]:
        inventory = region.get("inventory") or {}
        detection = region.get("detection") or {}
        region_resource_count = _inventory_resource_count(inventory)
        resources += region_resource_count
        graph = region.get("dependency_map") or inventory.get("dependency_map") or {}
        edges = graph.get("dependencies") or []
        relationships += len(edges)
        for edge in edges:
            evidence = edge.get("evidence") or {}
            source = edge.get("evidence_source") or evidence.get("source") or edge.get("provenance")
            if source:
                evidence_sources.add(str(source))
            confidence = str(edge.get("confidence") or evidence.get("confidence") or "").lower()
            if confidence in {"derived", "inferred"} or edge.get("evidence_class") == "derived":
                edge_evidence_classes["derived"] += 1
            elif confidence in {"uncertain", "low", "unverified", "not_scored", "assumed"}:
                edge_evidence_classes["uncertain_or_unscored"] += 1
            elif source or confidence in {"observed", "observed_configuration", "high"}:
                edge_evidence_classes["observed_configuration"] += 1
            else:
                edge_evidence_classes["missing_provenance"] += 1
        region_findings = detection.get("findings") or []
        findings += len(region_findings)
        local_errors = (inventory.get("collection_errors") or []) + (region.get("monitoring", {}).get("collection_errors") or [])
        errors.extend(local_errors)
        for record in _walk(inventory):
            source = record.get("evidence_source") or record.get("source_api") or record.get("collector")
            if source:
                evidence_sources.add(str(source))
        regions.append({"region": inventory.get("region"),
            "inventory_status": inventory.get("collection_status", "unknown"),
            "resource_count": region_resource_count,
            "relationship_count": len(edges), "finding_count": len(region_findings),
            "collection_errors": local_errors,
            "evidence_class": "observed_aws_control_plane_report"})
    serialized = json.dumps(report, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    complete = report.get("collection_status") == "complete" and not errors
    readiness_checks = {
        "live_collection_complete_for_reported_scope": complete,
        "relationship_provenance_present": edge_evidence_classes["missing_provenance"] == 0,
        "live_report_is_read_only": report.get("mode") == "read_only" or
            all(item.get("scan_status", {}).get("aws_api_mutations_performed") is False
                for item in report.get("regions", [])),
        "runtime_impact_independently_confirmed": False,
    }
    return {"schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "read_only_live_report_evidence_audit",
        "source_report": str(Path(report_path).resolve()) if report_path else None,
        "source_report_generated_at": report.get("generated_at"),
        "source_report_sha256": hashlib.sha256(serialized).hexdigest(),
        "evidence_class": "observed_aws_control_plane_report",
        "collection_status": report.get("collection_status", "unknown"),
        "complete_for_reported_scope": complete,
        "regions": regions,
        "totals": {"region_count": len(regions), "resource_count": resources,
            "relationship_count": relationships, "finding_count": findings,
            "collection_error_count": len(errors)},
        "relationship_evidence_classes": edge_evidence_classes,
        "readiness_checks": readiness_checks,
        "collection_errors": errors,
        "evidence_sources": sorted(evidence_sources),
        "interpretation_limits": [
            "AWS control-plane configuration and metrics are point-in-time observations.",
            "A topology path is a candidate dependency and does not establish runtime use, reachability, causality, or service impact.",
            "Completeness applies only to the selected regions and enabled collectors; it is not AWS-wide coverage.",
            "Synthetic evaluation labels and live AWS evidence are separate evidence classes.",
        ]}


def audit_report_file(report_path):
    path = Path(report_path)
    report = json.loads(path.read_text(encoding="utf-8"))
    return audit_live_report(report, path)
