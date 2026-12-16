"""Explainable root-cause candidate ranking strategies.

The legacy strategy preserves the original severity/count/degree heuristic.
The dependency-evidence strategy adds directed propagation evidence only for
relationship types whose direction is explicitly declared below.

Scores are deterministic heuristic ranking values, not probabilities.
"""
from collections import deque

SEVERITY_WEIGHTS = {
    "CRITICAL": 100,
    "HIGH": 70,
    "MEDIUM": 40,
    "LOW": 20,
    "INFO": 5,
}

# These relationship types have an explicit source -> target propagation
# meaning in the evaluation contract. Unknown and ambiguous relationships are
# deliberately excluded rather than treated as causal evidence.
CAUSAL_PROPAGATION_DIRECTIONS = {
    "causes": "source_to_target",
    "propagates_to": "source_to_target",
    "depends_on": "source_to_target",
}


def build_causal_adjacency(dependency_map, resource_keys):
    """Build a directed graph from explicitly supported causal relationships."""
    # Include unobserved intermediate resources: a causal path may pass
    # through a node that has no finding of its own.
    known = {
        (resource.get("type"), resource.get("id"))
        for resource in dependency_map.get("resources", [])
        if resource.get("type") and resource.get("id")
    }
    known.update(resource_keys)
    adjacency = {key: set() for key in known}
    reverse = {key: set() for key in known}

    for edge in dependency_map.get("dependencies", []):
        relationship = str(edge.get("relationship", "")).lower()
        direction = CAUSAL_PROPAGATION_DIRECTIONS.get(relationship)
        if direction is None:
            continue

        source = (edge.get("source_type"), edge.get("source"))
        target = (edge.get("target_type"), edge.get("target"))
        if source not in known or target not in known:
            continue

        if direction == "source_to_target":
            adjacency[source].add(target)
            reverse[target].add(source)

    return adjacency, reverse


def _reachable_finding_distances(start, adjacency, finding_keys):
    """Return shortest directed distances to other finding-bearing resources."""
    distances = {}
    visited = {start}
    queue = deque([(start, 0)])

    while queue:
        current, distance = queue.popleft()
        for neighbour in sorted(adjacency.get(current, set())):
            if neighbour in visited:
                continue
            visited.add(neighbour)
            next_distance = distance + 1
            queue.append((neighbour, next_distance))
            if neighbour in finding_keys and neighbour != start:
                distances[neighbour] = next_distance

    return distances


def _reachable_ancestors(start, reverse):
    """Return upstream resources that can reach the candidate."""
    visited = {start}
    queue = deque([start])
    while queue:
        current = queue.popleft()
        for neighbour in sorted(reverse.get(current, set())):
            if neighbour not in visited:
                visited.add(neighbour)
                queue.append(neighbour)
    visited.discard(start)
    return visited


def rank_candidates(resource_keys, findings_by_resource, undirected_adjacency,
                    dependency_map, strategy="legacy"):
    """Return ranked, explainable candidates for one connected finding group."""
    if strategy not in {"legacy", "dependency_evidence"}:
        raise ValueError("ranking strategy must be 'legacy' or 'dependency_evidence'.")

    if strategy == "legacy":
        return _rank_legacy(resource_keys, findings_by_resource, undirected_adjacency)

    return _rank_dependency_evidence(
        resource_keys, findings_by_resource, dependency_map
    )


def _rank_legacy(resource_keys, findings_by_resource, adjacency):
    """Original CloudBlast heuristic retained as a reproducible benchmark."""
    candidates = []
    for key in resource_keys:
        resource_findings = findings_by_resource[key]
        severities = [
            str(item.get("severity", "INFO")).upper()
            for item in resource_findings
        ]
        highest = max(severities, key=lambda value: SEVERITY_WEIGHTS.get(value, 0))
        severity_score = SEVERITY_WEIGHTS.get(highest, 0)
        finding_count_score = max(0, len(resource_findings) - 1) * 10
        relationship_count = len(adjacency.get(key, []))
        relationship_score = min(relationship_count, 5) * 2
        total = severity_score + finding_count_score + relationship_score

        candidates.append({
            "resource_id": key[1],
            "resource_type": key[0],
            "score": total,
            "score_breakdown": {
                "highest_severity": highest,
                "severity_score": severity_score,
                "finding_count": len(resource_findings),
                "finding_count_score": finding_count_score,
                "direct_relationship_count": relationship_count,
                "relationship_tiebreak_score": relationship_score,
            },
            "supporting_finding_ids": [
                item.get("finding_id") for item in resource_findings
            ],
            "ranking_explanation": [
                f"Highest observed severity: {highest} ({severity_score} points).",
                f"{len(resource_findings)} finding(s) on this resource "
                f"({finding_count_score} corroboration points).",
                f"{relationship_count} direct graph relationship(s) "
                f"({relationship_score} tie-break points).",
            ],
        })

    return sorted(
        candidates,
        key=lambda item: (
            -item["score"], item["resource_type"], item["resource_id"]
        ),
    )


def _rank_dependency_evidence(resource_keys, findings_by_resource, dependency_map):
    """Rank candidates using severity, directed downstream symptoms and evidence."""
    finding_keys = set(findings_by_resource)
    causal, reverse = build_causal_adjacency(dependency_map, resource_keys)
    candidates = []

    for key in resource_keys:
        resource_findings = findings_by_resource[key]
        severities = [
            str(item.get("severity", "INFO")).upper()
            for item in resource_findings
        ]
        highest = max(severities, key=lambda value: SEVERITY_WEIGHTS.get(value, 0))

        # Severity remains relevant, but is deliberately not dominant.
        severity_score = round(SEVERITY_WEIGHTS.get(highest, 0) * 0.15, 2)

        downstream = _reachable_finding_distances(key, causal, finding_keys)
        downstream_support = round(
            sum(40.0 / distance for distance in downstream.values()), 2
        )

        upstream_roots = _reachable_ancestors(key, reverse) & finding_keys
        upstream_penalty = round(25.0 * len(upstream_roots), 2)

        # Multiple distinct observations provide modest corroboration.
        corroboration_score = round(min(max(len(resource_findings) - 1, 0), 3) * 4.0, 2)

        total = round(
            severity_score + downstream_support + corroboration_score
            - upstream_penalty, 2
        )

        explanations = [
            f"Highest severity is {highest}; contributes {severity_score} points.",
            f"Directed paths reach {len(downstream)} other finding-bearing "
            f"resource(s); downstream support contributes {downstream_support} points.",
            f"{len(upstream_roots)} finding-bearing upstream candidate(s) "
            f"reach this resource; symptom-position adjustment is -{upstream_penalty} points.",
            f"Additional observations on this resource contribute "
            f"{corroboration_score} corroboration points.",
        ]
        if not downstream and not upstream_roots:
            explanations.append(
                "No supported directed propagation path was available; "
                "topology alone was not treated as causal evidence."
            )

        candidates.append({
            "resource_id": key[1],
            "resource_type": key[0],
            "score": total,
            "score_breakdown": {
                "highest_severity": highest,
                "severity_score": severity_score,
                "finding_count": len(resource_findings),
                "corroboration_score": corroboration_score,
                "downstream_finding_resource_count": len(downstream),
                "downstream_finding_distances": {
                    f"{item[0]}::{item[1]}": distance
                    for item, distance in sorted(downstream.items())
                },
                "downstream_support_score": downstream_support,
                "upstream_finding_resource_count": len(upstream_roots),
                "upstream_finding_resource_ids": sorted(item[1] for item in upstream_roots),
                "upstream_symptom_position_penalty": upstream_penalty,
                "causal_relationship_types_supported": sorted(CAUSAL_PROPAGATION_DIRECTIONS),
            },
            "supporting_finding_ids": [
                item.get("finding_id") for item in resource_findings
            ],
            "ranking_explanation": explanations,
        })

    return sorted(
        candidates,
        key=lambda item: (
            -item["score"],
            -SEVERITY_WEIGHTS.get(item["score_breakdown"]["highest_severity"], 0),
            -item["score_breakdown"]["finding_count"],
            item["resource_type"],
            item["resource_id"],
        ),
    )
