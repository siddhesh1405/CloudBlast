"""Unified, read-only CloudBlast detection and reporting engine."""

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from detection.network_detector import detect_network_issues
from detection.security_detector import detect_security_issues
from dependency_graph import DependencyGraph

from detection.ec2_detector import detect_ec2_issues
from detection.s3_detector import detect_s3_issues
from detection.extended_service_detector import detect_extended_service_issues

SCHEMA_VERSION = 1

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def _validate_dependency_map(dependency_map):
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    if not isinstance(dependency_map.get("resources"), list):
        raise ValueError("Dependency map must contain a resources list.")

    if not isinstance(dependency_map.get("dependencies"), list):
        raise ValueError("Dependency map must contain a dependencies list.")

    seen_resource_keys = set()
    for resource in dependency_map["resources"]:
        if not isinstance(resource, dict):
            raise ValueError("Each resource must be a dictionary.")

        if not resource.get("id") or not resource.get("type"):
            raise ValueError("Each resource must contain an id and type.")

        resource_key = (resource["type"], resource["id"])
        if resource_key in seen_resource_keys:
            raise ValueError(
                f"Duplicate resource identity: {resource['type']}:{resource['id']}."
            )
        seen_resource_keys.add(resource_key)


def _attach_impact(finding, dependency_map):
    """Attach dependency impact without overstating unsupported analysis."""

    resource_id = finding["resource_id"]

    try:
        graph = DependencyGraph(dependency_map)
        affected_resources = graph.possible_impact_paths(
            finding["resource_type"], resource_id
        )

        finding["impact"] = {
            "status": "analysed",
            "affected_resource_count": len(affected_resources),
            "confirmed_affected_resource_count": 0,
            "affected_resources": affected_resources,
            "scope_note": (
                "Possible topology paths are review candidates; they do not "
                "confirm runtime dependency or service impact."
            )
        }

    except (ValueError, KeyError, TypeError) as error:
        finding["impact"] = {
            "status": "unavailable",
            "affected_resource_count": None,
            "affected_resources": [],
            "reason": str(error)
        }

    return finding


def _make_unique_finding_ids(findings):
    """Prevent collisions when multiple rules produce the same finding ID."""

    counts = Counter()

    for finding in findings:
        original_id = finding["finding_id"]
        counts[original_id] += 1

        if counts[original_id] > 1:
            finding["finding_id"] = (
                f"{original_id}-{counts[original_id]}"
            )


def _sort_findings(findings):
    return sorted(
        findings,
        key=lambda finding: (
            SEVERITY_ORDER.get(finding["severity"], 99),
            finding["category"],
            finding["resource_type"],
            finding["resource_id"],
            finding["code"],
            finding["finding_id"]
        )
    )


def _build_summary(findings):
    severity_counts = {
        severity: 0
        for severity in SEVERITY_ORDER
    }

    category_counts = Counter()

    for finding in findings:
        severity = finding["severity"]

        if severity not in severity_counts:
            severity_counts[severity] = 0

        severity_counts[severity] += 1
        category_counts[finding["category"]] += 1

    return {
        "total_findings": len(findings),
        "by_severity": severity_counts,
        "by_category": dict(sorted(category_counts.items())),
        "critical_or_high": (
            severity_counts["CRITICAL"] + severity_counts["HIGH"]
        ),
        "resources_with_findings": len({
            finding["resource_id"]
            for finding in findings
        })
    }


def run_detection(
    dependency_map,
    expected_internet_subnet_ids=None,
    include_impact=True
):
    """
    Run all currently integrated detectors and produce one report.

    The engine is read-only: it does not change AWS resources.
    """

    _validate_dependency_map(dependency_map)

    findings = []

    findings.extend(
        detect_network_issues(
            dependency_map,
            expected_internet_subnet_ids=expected_internet_subnet_ids
        )
    )

    findings.extend(
        detect_security_issues(dependency_map)
    )

    findings.extend(
        detect_ec2_issues(dependency_map)
    )

    findings.extend(
        detect_s3_issues(dependency_map)
    )

    findings.extend(detect_extended_service_issues(dependency_map))

    # Work on copies so detector results are not modified by the engine.
    findings = [dict(finding) for finding in findings]

    for finding in findings:
        finding["remediation_status"] = "manual intervention required (remediation on hold)"

    _make_unique_finding_ids(findings)

    if include_impact:
        findings = [
            _attach_impact(finding, dependency_map)
            for finding in findings
        ]
    else:
        for finding in findings:
            finding["impact"] = {
                "status": "not_requested",
                "affected_resource_count": None,
                "affected_resources": []
            }

    findings = _sort_findings(findings)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine": "CloudBlast Unified Detection Engine",
        "read_only": True,
        "summary": _build_summary(findings),
        "findings": findings
    }


def save_detection_report(report, file_path):
    """Save a detection report as formatted JSON."""

    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    if report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported report schema version.")

    if not isinstance(report.get("findings"), list):
        raise ValueError("Report must contain a findings list.")

    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return str(path)


def load_detection_report(file_path):
    """Load and validate a previously saved detection report."""

    path = Path(file_path)

    with path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    if not isinstance(report, dict):
        raise ValueError("Detection report must be a JSON object.")

    if report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported report schema version.")

    if not isinstance(report.get("findings"), list):
        raise ValueError("Detection report must contain a findings list.")

    if not isinstance(report.get("summary"), dict):
        raise ValueError("Detection report must contain a summary.")

    return report
