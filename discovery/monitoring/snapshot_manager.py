
"""Capture, save and load versioned CloudBlast environment snapshots."""

import copy
import json
from datetime import datetime, timezone
from pathlib import Path


SNAPSHOT_SCHEMA_VERSION = 1


def _validate_dependency_map(dependency_map):
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    if not isinstance(dependency_map.get("resources"), list):
        raise ValueError("Dependency map must contain a resources list.")

    if not isinstance(dependency_map.get("dependencies"), list):
        raise ValueError("Dependency map must contain a dependencies list.")

    for resource in dependency_map["resources"]:
        if not isinstance(resource, dict):
            raise ValueError("Every resource must be a dictionary.")
        if not resource.get("id") or not resource.get("type"):
            raise ValueError("Every resource must have an id and type.")

    for dependency in dependency_map["dependencies"]:
        required = ("source", "source_type", "target",
                    "target_type", "relationship")
        if not isinstance(dependency, dict):
            raise ValueError("Every dependency must be a dictionary.")
        if any(not dependency.get(field) for field in required):
            raise ValueError(
                "Every dependency must contain source, source_type, "
                "target, target_type and relationship."
            )


def build_snapshot(dependency_map, captured_at=None):
    """Build a stable, timestamped snapshot from a dependency map."""
    _validate_dependency_map(dependency_map)

    resources = copy.deepcopy(dependency_map["resources"])
    dependencies = copy.deepcopy(dependency_map["dependencies"])

    resources.sort(key=lambda item: (item["type"], item["id"]))

    dependencies.sort(
        key=lambda item: (
            item["source"],
            item["relationship"],
            item["target"]
        )
    )

    if captured_at is None:
        captured_at = datetime.now(timezone.utc).isoformat()

    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "captured_at": captured_at,
        "resources": resources,
        "dependencies": dependencies
    }


def save_snapshot(snapshot, file_path):
    """Save a snapshot as formatted JSON."""
    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot must be a dictionary.")

    required = ("schema_version", "captured_at",
                "resources", "dependencies")
    if any(field not in snapshot for field in required):
        raise ValueError("Snapshot is missing required fields.")

    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(snapshot, file, indent=4, sort_keys=True)

    return str(path)


def load_snapshot(file_path):
    """Load and validate a previously saved JSON snapshot."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Snapshot not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        snapshot = json.load(file)

    if not isinstance(snapshot, dict):
        raise ValueError("Snapshot file must contain a JSON object.")

    required = ("schema_version", "captured_at",
                "resources", "dependencies")
    if any(field not in snapshot for field in required):
        raise ValueError("Snapshot file is missing required fields.")

    if snapshot["schema_version"] != SNAPSHOT_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported snapshot schema version: "
            f"{snapshot['schema_version']}"
        )

    _validate_dependency_map(snapshot)

    return snapshot


def capture_snapshot(dependency_map, file_path):
    """Build and save a snapshot in one operation."""
    snapshot = build_snapshot(dependency_map)
    save_snapshot(snapshot, file_path)
    return snapshot
