
import json
import pytest

from monitoring.snapshot_manager import (
    build_snapshot,
    save_snapshot,
    load_snapshot,
    capture_snapshot
)
from monitoring.change_detector import compare_snapshots


def sample_map():
    return {
        "resources": [
            {"id": "vpc-1", "type": "VPC", "cidr": "10.0.0.0/16"},
            {"id": "subnet-1", "type": "Subnet", "cidr": "10.0.1.0/24"}
        ],
        "dependencies": [
            {
                "source": "subnet-1",
                "source_type": "Subnet",
                "target": "vpc-1",
                "target_type": "VPC",
                "relationship": "belongs_to"
            }
        ]
    }


def test_build_snapshot_contains_metadata():
    snapshot = build_snapshot(
        sample_map(),
        captured_at="2026-11-16T10:00:00+00:00"
    )

    assert snapshot["schema_version"] == 1
    assert snapshot["captured_at"] == "2026-11-16T10:00:00+00:00"
    assert len(snapshot["resources"]) == 2
    assert len(snapshot["dependencies"]) == 1


def test_build_snapshot_does_not_modify_original_map():
    dependency_map = sample_map()
    original = json.loads(json.dumps(dependency_map))

    build_snapshot(dependency_map)

    assert dependency_map == original


def test_save_and_load_snapshot(tmp_path):
    snapshot = build_snapshot(sample_map())
    path = tmp_path / "snapshots" / "baseline.json"

    save_snapshot(snapshot, path)
    loaded = load_snapshot(path)

    assert loaded == snapshot


def test_capture_snapshot_saves_file(tmp_path):
    path = tmp_path / "baseline.json"

    snapshot = capture_snapshot(sample_map(), path)

    assert path.exists()
    assert load_snapshot(path) == snapshot


def test_load_missing_snapshot_raises_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_snapshot(tmp_path / "missing.json")


def test_added_resource_is_detected():
    previous = build_snapshot(sample_map())
    current_map = sample_map()
    current_map["resources"].append({
        "id": "sg-1",
        "type": "SecurityGroup",
        "name": "web"
    })
    current = build_snapshot(current_map)

    result = compare_snapshots(previous, current)

    assert result["has_changes"] is True
    assert result["summary"]["added_resources"] == 1
    assert result["resource_changes"][0]["change_type"] == "ADDED"
    assert result["resource_changes"][0]["resource_id"] == "sg-1"


def test_removed_resource_is_detected():
    previous_map = sample_map()
    previous_map["resources"].append({
        "id": "sg-1",
        "type": "SecurityGroup",
        "name": "web"
    })
    previous = build_snapshot(previous_map)
    current = build_snapshot(sample_map())

    result = compare_snapshots(previous, current)

    assert result["summary"]["removed_resources"] == 1
    assert any(
        change["resource_id"] == "sg-1"
        and change["change_type"] == "REMOVED"
        for change in result["resource_changes"]
    )


def test_modified_resource_reports_changed_fields():
    previous = build_snapshot(sample_map())
    current_map = sample_map()
    current_map["resources"][0]["cidr"] = "10.1.0.0/16"
    current = build_snapshot(current_map)

    result = compare_snapshots(previous, current)

    assert result["summary"]["modified_resources"] == 1

    change = next(
        item for item in result["resource_changes"]
        if item["resource_id"] == "vpc-1"
    )

    assert change["change_type"] == "MODIFIED"
    assert change["changed_fields"]["cidr"]["before"] == "10.0.0.0/16"
    assert change["changed_fields"]["cidr"]["after"] == "10.1.0.0/16"


def test_unchanged_snapshots_report_no_changes():
    previous = build_snapshot(sample_map())
    current = build_snapshot(sample_map())

    result = compare_snapshots(previous, current)

    assert result["has_changes"] is False
    assert result["summary"]["total_changes"] == 0
    assert result["resource_changes"] == []
    assert result["dependency_changes"] == []


def test_dependency_addition_is_detected():
    previous = build_snapshot(sample_map())
    current_map = sample_map()
    current_map["dependencies"].append({
        "source": "subnet-1",
        "source_type": "Subnet",
        "target": "sg-1",
        "target_type": "SecurityGroup",
        "relationship": "associated_with"
    })
    current = build_snapshot(current_map)

    result = compare_snapshots(previous, current)

    assert result["summary"]["added_dependencies"] == 1
    assert result["dependency_changes"][0]["change_type"] == "ADDED"


def test_dependency_removal_is_detected():
    previous = build_snapshot(sample_map())
    current_map = sample_map()
    current_map["dependencies"] = []
    current = build_snapshot(current_map)

    result = compare_snapshots(previous, current)

    assert result["summary"]["removed_dependencies"] == 1
    assert result["dependency_changes"][0]["change_type"] == "REMOVED"


def test_list_order_does_not_create_false_resource_change():
    previous_map = sample_map()
    previous_map["resources"][0]["tags"] = [
        {"Key": "Name", "Value": "CloudBlast"},
        {"Key": "Environment", "Value": "Test"}
    ]

    current_map = sample_map()
    current_map["resources"][0]["tags"] = [
        {"Key": "Environment", "Value": "Test"},
        {"Key": "Name", "Value": "CloudBlast"}
    ]

    result = compare_snapshots(
        build_snapshot(previous_map),
        build_snapshot(current_map)
    )

    assert result["summary"]["modified_resources"] == 0


def test_duplicate_resource_is_rejected():
    snapshot = build_snapshot(sample_map())
    snapshot["resources"].append({
        "id": "vpc-1",
        "type": "VPC"
    })

    with pytest.raises(ValueError, match="Duplicate resource"):
        compare_snapshots(snapshot, build_snapshot(sample_map()))


def test_invalid_dependency_map_is_rejected():
    with pytest.raises(ValueError):
        build_snapshot({"resources": []})
