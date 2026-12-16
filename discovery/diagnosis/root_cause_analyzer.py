"""Explainable, dependency-aware root-cause analysis for CloudBlast."""

import hashlib
import json
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from diagnosis.ranking import rank_candidates


SEVERITY_WEIGHTS = {
    "CRITICAL": 100,
    "HIGH": 70,
    "MEDIUM": 40,
    "LOW": 20,
    "INFO": 5
}

ENGINE_NAME = "CloudBlast Explainable Root Cause Analyzer"


def _validate_inputs(dependency_map, detection_report):
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    if not isinstance(dependency_map.get("resources"), list):
        raise ValueError("Dependency map must contain a resources list.")

    if not isinstance(dependency_map.get("dependencies"), list):
        raise ValueError("Dependency map must contain a dependencies list.")

    if not isinstance(detection_report, dict):
        raise ValueError("Detection report must be a dictionary.")

    if not isinstance(detection_report.get("findings"), list):
        raise ValueError("Detection report must contain a findings list.")


def _resource_key(resource_type, resource_id):
    return resource_type, resource_id


def _build_graph(dependency_map):
    """Build an undirected graph for topology-based relationship analysis."""

    resources = {}

    for resource in dependency_map["resources"]:
        key = _resource_key(resource.get("type"), resource.get("id"))

        if not all(key):
            continue

        resources[key] = resource

    adjacency = {key: [] for key in resources}

    for dependency in dependency_map["dependencies"]:
        source = _resource_key(
            dependency.get("source_type"),
            dependency.get("source")
        )
        target = _resource_key(
            dependency.get("target_type"),
            dependency.get("target")
        )

        if source not in resources or target not in resources:
            continue

        edge = {
            "relationship": dependency.get("relationship", "unknown"),
            "source": source,
            "target": target
        }

        adjacency[source].append({
            "resource": target,
            "edge": edge
        })

        adjacency[target].append({
            "resource": source,
            "edge": edge
        })

    return resources, adjacency


def _group_connected_findings(findings, adjacency):
    """Group findings connected through any path in the dependency graph."""

    findings_by_resource = {}

    for finding in findings:
        key = _resource_key(
            finding.get("resource_type"),
            finding.get("resource_id")
        )
        findings_by_resource.setdefault(key, []).append(finding)

    remaining = set(findings_by_resource)
    groups = []

    while remaining:
        start = min(remaining)
        remaining.remove(start)

        component = {start}
        visited = {start}
        queue = deque([start])

        while queue:
            current = queue.popleft()

            for neighbour in adjacency.get(current, []):
                next_key = neighbour["resource"]

                if next_key in visited:
                    continue

                visited.add(next_key)
                queue.append(next_key)

                if next_key in remaining:
                    remaining.remove(next_key)
                    component.add(next_key)

        group_findings = []

        for key in component:
            group_findings.extend(findings_by_resource[key])

        groups.append({
            "resource_keys": sorted(component),
            "findings": sorted(
                group_findings,
                key=lambda item: (
                    -SEVERITY_WEIGHTS.get(
                        str(item.get("severity", "INFO")).upper(), 0
                    ),
                    item.get("finding_id", "")
                )
            )
        })

    return groups


def _related_resources(resource_key, adjacency, resources):
    """Return directly connected resources, not confirmed impacted resources."""

    related = []
    seen = set()

    for neighbour in adjacency.get(resource_key, []):
        key = neighbour["resource"]

        if key in seen:
            continue

        seen.add(key)
        resource = resources[key]

        related.append({
            "resource_id": key[1],
            "resource_type": key[0],
            "relationship": neighbour["edge"]["relationship"]
        })

    return sorted(
        related,
        key=lambda item: (item["resource_type"], item["resource_id"])
    )


def _score_candidates(resource_keys, findings_by_resource, adjacency,
                     dependency_map, ranking_strategy="legacy"):
    """Delegate to a named, explainable ranking strategy."""
    return rank_candidates(
        resource_keys,
        findings_by_resource,
        adjacency,
        dependency_map,
        strategy=ranking_strategy
    )


def _confidence_assessment(findings, candidates):
    """Assign a cautious evidence-based confidence label."""

    finding_resource_count = len({
        (item.get("resource_type"), item.get("resource_id"))
        for item in findings
    })

    if len(findings) >= 2 and finding_resource_count >= 2:
        confidence = "MEDIUM"
        explanation = (
            "Multiple findings exist across connected resources. "
            "The graph supports a possible relationship, but temporal "
            "and operational telemetry is not yet available to prove causality."
        )
    else:
        confidence = "LOW"
        explanation = (
            "The diagnosis is based on one finding or one finding-bearing "
            "resource. The detected condition is supported by evidence, "
            "but root-cause certainty is limited."
        )

    return {
        "level": confidence,
        "explanation": explanation,
        "limitations": [
            "No temporal event correlation is performed.",
            "Metrics, logs and distributed traces are not analysed.",
            "Dependency relationships indicate topology, not proven causality.",
            "Candidate scores are ranking heuristics, not probabilities."
        ]
    }


def _build_diagnosis(group, resources, adjacency, dependency_map, ranking_strategy):
    findings = group["findings"]

    findings_by_resource = {}

    for finding in findings:
        key = _resource_key(
            finding.get("resource_type"),
            finding.get("resource_id")
        )
        findings_by_resource.setdefault(key, []).append(finding)

    candidates = _score_candidates(
        group["resource_keys"],
        findings_by_resource,
        adjacency,
        dependency_map,
        ranking_strategy
    )

    primary = candidates[0]
    primary_key = (
        primary["resource_type"],
        primary["resource_id"]
    )

    related = _related_resources(
        primary_key,
        adjacency,
        resources
    )

    highest_severity = primary["score_breakdown"]["highest_severity"]

    diagnosis_material = "|".join(sorted(
        str(item.get("finding_id", "unknown"))
        for item in findings
    ))

    diagnosis_id = "DIA-" + hashlib.sha256(
        diagnosis_material.encode("utf-8")
    ).hexdigest()[:12].upper()

    recommendations = []

    for finding in findings:
        recommendation = finding.get("recommendation")

        if recommendation and recommendation not in recommendations:
            recommendations.append(recommendation)

    evidence = []

    for finding in findings:
        evidence.append({
            "finding_id": finding.get("finding_id"),
            "code": finding.get("code"),
            "severity": finding.get("severity"),
            "resource_id": finding.get("resource_id"),
            "resource_type": finding.get("resource_type"),
            "title": finding.get("title"),
            "description": finding.get("description"),
            "observed_values": finding.get("evidence", {})
        })

    return {
        "diagnosis_id": diagnosis_id,
        "title": f"Potential root cause associated with {primary['resource_type']}",
        "status": "candidate",
        "ranking_strategy": ranking_strategy,
        "highest_severity": highest_severity,
        "primary_candidate": primary,
        "root_cause_candidates": candidates,
        "evidence": evidence,
        "related_resources": related,
        "potentially_affected_resources": [],
        "impact_assessment": {
            "status": "topology_only",
            "confirmed_affected_resource_count": 0,
            "note": (
                "CloudBlast has not established confirmed service impact. "
                "Related resources describe direct graph neighbours only."
            )
        },
        "recommendations": recommendations,
        "confidence": _confidence_assessment(findings, candidates)
    }


def analyse_root_causes(dependency_map, detection_report, ranking_strategy="legacy"):
    """Generate explainable root-cause diagnosis candidates."""

    _validate_inputs(dependency_map, detection_report)
    if ranking_strategy not in {"legacy", "dependency_evidence"}:
        raise ValueError(
            "ranking_strategy must be 'legacy' or 'dependency_evidence'."
        )

    resources, adjacency = _build_graph(dependency_map)
    findings = detection_report["findings"]

    if not findings:
        return {
            "schema_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine": ENGINE_NAME,
            "ranking_strategy": ranking_strategy,
            "source_finding_count": 0,
            "diagnosis_count": 0,
            "diagnoses": []
        }

    groups = _group_connected_findings(findings, adjacency)

    diagnoses = [
        _build_diagnosis(
            group, resources, adjacency, dependency_map, ranking_strategy
        )
        for group in groups
    ]

    diagnoses.sort(
        key=lambda item: (
            -SEVERITY_WEIGHTS.get(item["highest_severity"], 0),
            item["diagnosis_id"]
        )
    )

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine": ENGINE_NAME,
        "ranking_strategy": ranking_strategy,
        "source_finding_count": len(findings),
        "diagnosis_count": len(diagnoses),
        "diagnoses": diagnoses
    }


def save_diagnosis_report(diagnosis_report, file_path):
    """Save a diagnosis report as JSON."""

    if not isinstance(diagnosis_report, dict):
        raise ValueError("Diagnosis report must be a dictionary.")

    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = path.with_suffix(path.suffix + ".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(diagnosis_report, file, indent=4)

    temporary_path.replace(path)