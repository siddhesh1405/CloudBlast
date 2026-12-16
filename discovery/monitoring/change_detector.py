
"""Compare CloudBlast snapshots and assess potential resource impact."""

import json

from dependency_graph import DependencyGraph


def _validate_snapshot(snapshot, label):
    if not isinstance(snapshot, dict):
        raise ValueError(f"{label} snapshot must be a dictionary.")

    if not isinstance(snapshot.get("resources"), list):
        raise ValueError(f"{label} snapshot must contain resources.")

    if not isinstance(snapshot.get("dependencies"), list):
        raise ValueError(f"{label} snapshot must contain dependencies.")

    for resource in snapshot["resources"]:
        if not isinstance(resource, dict):
            raise ValueError(f"{label} snapshot has an invalid resource.")
        if not resource.get("id") or not resource.get("type"):
            raise ValueError(
                f"{label} snapshot contains a resource without id/type."
            )


def _canonical(value):
    """Normalise nested JSON values for stable comparisons."""
    if isinstance(value, dict):
        return {
            key: _canonical(value[key])
            for key in sorted(value)
        }

    if isinstance(value, list):
        normalised = [_canonical(item) for item in value]
        return sorted(
            normalised,
            key=lambda item: json.dumps(item, sort_keys=True)
        )

    return value


def _resource_key(resource):
    return resource["type"], resource["id"]


def _dependency_key(dependency):
    return (
        dependency["source"],
        dependency["source_type"],
        dependency["target"],
        dependency["target_type"],
        dependency["relationship"]
    )


def _resource_index(snapshot):
    index = {}

    for resource in snapshot["resources"]:
        key = _resource_key(resource)

        if key in index:
            raise ValueError(f"Duplicate resource in snapshot: {key}")

        index[key] = resource

    return index


def _dependency_index(snapshot):
    index = {}

    for dependency in snapshot["dependencies"]:
        key = _dependency_key(dependency)
        index[key] = dependency

    return index


def _changed_fields(old_resource, new_resource):
    fields = {}

    all_fields = (
        set(old_resource.keys()) | set(new_resource.keys())
    ) - {"id", "type"}

    for field in sorted(all_fields):
        old_value = old_resource.get(field)
        new_value = new_resource.get(field)

        if _canonical(old_value) != _canonical(new_value):
            fields[field] = {
                "before": old_value,
                "after": new_value
            }

    return fields


def _assess_impact(snapshot, resource_type, resource_id):
    """Use the shared typed graph engine for a changed resource's impact."""
    try:
        graph = DependencyGraph(snapshot)
        resources = graph.possible_impact_paths(resource_type, resource_id)
        return {
            "status": "completed",
            "resources": resources,
            "potential_resource_count": len(resources),
            "confirmed_affected_resource_count": 0,
            "interpretation": (
                "Paths show possible topology-related review targets; they do "
                "not confirm runtime dependency or service impact."
            )
        }
    except ValueError as error:
        return {
            "status": "unavailable",
            "reason": str(error),
            "resources": []
        }


def compare_snapshots(
    previous_snapshot,
    current_snapshot,
    include_impact=True
):
    """
    Compare two snapshots.

    Resource changes are classified as ADDED, REMOVED or MODIFIED.
    Dependency changes are classified as ADDED or REMOVED.
    """
    _validate_snapshot(previous_snapshot, "Previous")
    _validate_snapshot(current_snapshot, "Current")

    previous_resources = _resource_index(previous_snapshot)
    current_resources = _resource_index(current_snapshot)

    previous_dependencies = _dependency_index(previous_snapshot)
    current_dependencies = _dependency_index(current_snapshot)

    resource_changes = []

    previous_keys = set(previous_resources)
    current_keys = set(current_resources)

    # Resources newly discovered.
    for key in sorted(current_keys - previous_keys):
        resource = current_resources[key]

        change = {
            "change_type": "ADDED",
            "resource_id": resource["id"],
            "resource_type": resource["type"],
            "changed_fields": {},
            "impact": None
        }

        if include_impact:
            change["impact"] = _assess_impact(
                current_snapshot, resource["type"], resource["id"]
            )

        resource_changes.append(change)

    # Resources no longer discovered.
    for key in sorted(previous_keys - current_keys):
        resource = previous_resources[key]

        change = {
            "change_type": "REMOVED",
            "resource_id": resource["id"],
            "resource_type": resource["type"],
            "changed_fields": {},
            "impact": None
        }

        if include_impact:
            change["impact"] = _assess_impact(
                previous_snapshot, resource["type"], resource["id"]
            )

        resource_changes.append(change)

    # Resources present in both snapshots.
    for key in sorted(previous_keys & current_keys):
        old_resource = previous_resources[key]
        new_resource = current_resources[key]

        fields = _changed_fields(old_resource, new_resource)

        if fields:
            change = {
                "change_type": "MODIFIED",
                "resource_id": new_resource["id"],
                "resource_type": new_resource["type"],
                "changed_fields": fields,
                "impact": None
            }

            if include_impact:
                change["impact"] = _assess_impact(
                    current_snapshot, new_resource["type"], new_resource["id"]
                )

            resource_changes.append(change)

    dependency_changes = []

    previous_edges = set(previous_dependencies)
    current_edges = set(current_dependencies)

    for key in sorted(current_edges - previous_edges):
        dependency_changes.append({
            "change_type": "ADDED",
            "dependency": current_dependencies[key]
        })

    for key in sorted(previous_edges - current_edges):
        dependency_changes.append({
            "change_type": "REMOVED",
            "dependency": previous_dependencies[key]
        })

    counts = {
        "added_resources": sum(
            item["change_type"] == "ADDED"
            for item in resource_changes
        ),
        "removed_resources": sum(
            item["change_type"] == "REMOVED"
            for item in resource_changes
        ),
        "modified_resources": sum(
            item["change_type"] == "MODIFIED"
            for item in resource_changes
        ),
        "added_dependencies": sum(
            item["change_type"] == "ADDED"
            for item in dependency_changes
        ),
        "removed_dependencies": sum(
            item["change_type"] == "REMOVED"
            for item in dependency_changes
        )
    }

    counts["total_changes"] = sum(counts.values())

    return {
        "previous_snapshot": previous_snapshot.get("captured_at"),
        "current_snapshot": current_snapshot.get("captured_at"),
        "has_changes": counts["total_changes"] > 0,
        "summary": counts,
        "resource_changes": resource_changes,
        "dependency_changes": dependency_changes
    }
