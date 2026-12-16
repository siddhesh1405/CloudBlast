import json

import pytest

from diagnosis.root_cause_analyzer import (
    analyse_root_causes,
    save_diagnosis_report
)


def make_finding(
    finding_id="F-1",
    resource_id="bucket-1",
    resource_type="S3Bucket",
    severity="INFO"
):
    return {
        "finding_id": finding_id,
        "category": "security",
        "code": "VERSIONING_DISABLED",
        "severity": severity,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "title": "S3 bucket versioning is disabled",
        "description": "Object versioning is not enabled.",
        "evidence": {"versioning_status": "Disabled"},
        "recommendation": "Consider enabling versioning."
    }


def make_map(resources=None, dependencies=None):
    return {
        "resources": resources or [],
        "dependencies": dependencies or []
    }


def test_single_s3_finding_creates_low_confidence_diagnosis():
    dependency_map = make_map([
        {"type": "S3Bucket", "id": "bucket-1"}
    ])

    report = {"findings": [make_finding()]}

    result = analyse_root_causes(dependency_map, report)

    assert result["diagnosis_count"] == 1

    diagnosis = result["diagnoses"][0]

    assert diagnosis["primary_candidate"]["resource_id"] == "bucket-1"
    assert diagnosis["confidence"]["level"] == "LOW"
    assert diagnosis["highest_severity"] == "INFO"
    assert diagnosis["related_resources"] == []


def test_no_findings_returns_empty_diagnoses():
    result = analyse_root_causes(
        make_map(),
        {"findings": []}
    )

    assert result["source_finding_count"] == 0
    assert result["diagnosis_count"] == 0
    assert result["diagnoses"] == []


def test_connected_findings_are_grouped_through_intermediate_resource():
    dependency_map = make_map(
        resources=[
            {"type": "EC2Instance", "id": "i-1"},
            {"type": "NetworkInterface", "id": "eni-1"},
            {"type": "SecurityGroup", "id": "sg-1"}
        ],
        dependencies=[
            {
                "source": "i-1",
                "source_type": "EC2Instance",
                "target": "eni-1",
                "target_type": "NetworkInterface",
                "relationship": "uses"
            },
            {
                "source": "sg-1",
                "source_type": "SecurityGroup",
                "target": "eni-1",
                "target_type": "NetworkInterface",
                "relationship": "attached_to"
            }
        ]
    )

    report = {
        "findings": [
            make_finding(
                "F-EC2",
                "i-1",
                "EC2Instance",
                "HIGH"
            ),
            make_finding(
                "F-SG",
                "sg-1",
                "SecurityGroup",
                "MEDIUM"
            )
        ]
    }

    result = analyse_root_causes(dependency_map, report)

    assert result["diagnosis_count"] == 1
    assert len(result["diagnoses"][0]["evidence"]) == 2
    assert result["diagnoses"][0]["confidence"]["level"] == "MEDIUM"


def test_disconnected_findings_create_separate_diagnoses():
    dependency_map = make_map([
        {"type": "S3Bucket", "id": "bucket-1"},
        {"type": "EC2Instance", "id": "i-1"}
    ])

    report = {
        "findings": [
            make_finding("F-S3", "bucket-1", "S3Bucket"),
            make_finding("F-EC2", "i-1", "EC2Instance", "HIGH")
        ]
    }

    result = analyse_root_causes(dependency_map, report)

    assert result["diagnosis_count"] == 2


def test_high_severity_candidate_ranks_above_info_candidate():
    dependency_map = make_map([
        {"type": "S3Bucket", "id": "bucket-1"},
        {"type": "EC2Instance", "id": "i-1"}
    ])

    report = {
        "findings": [
            make_finding("F-INFO", "bucket-1", "S3Bucket", "INFO"),
            make_finding("F-HIGH", "i-1", "EC2Instance", "HIGH")
        ]
    }

    result = analyse_root_causes(dependency_map, report)

    high_diagnosis = next(
        item for item in result["diagnoses"]
        if item["highest_severity"] == "HIGH"
    )

    assert high_diagnosis["primary_candidate"]["resource_id"] == "i-1"


def test_related_resources_are_not_claimed_as_confirmed_impact():
    dependency_map = make_map(
        resources=[
            {"type": "EC2Instance", "id": "i-1"},
            {"type": "NetworkInterface", "id": "eni-1"}
        ],
        dependencies=[
            {
                "source": "i-1",
                "source_type": "EC2Instance",
                "target": "eni-1",
                "target_type": "NetworkInterface",
                "relationship": "uses"
            }
        ]
    )

    report = {
        "findings": [
            make_finding("F-EC2", "i-1", "EC2Instance", "HIGH")
        ]
    }

    result = analyse_root_causes(dependency_map, report)
    diagnosis = result["diagnoses"][0]

    assert len(diagnosis["related_resources"]) == 1
    assert diagnosis["potentially_affected_resources"] == []
    assert diagnosis["impact_assessment"]["status"] == "topology_only"


def test_live_diagnosis_marks_partial_graph_and_impact_as_incomplete():
    from diagnosis.live_diagnosis import analyse_live_state
    dependency_map = make_map([{"type":"S3Bucket","id":"bucket-1"}])
    dependency_map["collection_status"] = "incomplete"
    detection = {"findings":[make_finding()]}
    result = analyse_live_state(dependency_map,detection,{"signals":[],"collection_errors":[]})
    diagnosis=result["diagnoses"][0]
    assert result["evidence_completeness"] == "incomplete"
    assert diagnosis["confidence"]["level"] == "LOW"
    assert any("relationships may be missing" in x for x in diagnosis["confidence"]["limitations"])
    assert diagnosis["impact_assessment"]["status"] == "partial_topology_only"
    assert diagnosis["impact_assessment"]["confirmed_affected_resource_count"] == 0


def test_partial_graph_does_not_claim_unseen_related_resources_are_absent():
    from diagnosis.live_diagnosis import analyse_live_state
    dependency_map=make_map([{"type":"S3Bucket","id":"bucket-1"}])
    dependency_map["collection_status"]="incomplete"
    result=analyse_live_state(dependency_map,{"findings":[make_finding()]},{"signals":[]})
    assert "absence from this graph is not evidence of absence" in result["completeness_note"]
    assert "resources not shown may still be related" in result["diagnoses"][0]["impact_assessment"]["note"]


def test_invalid_dependency_map_is_rejected():
    with pytest.raises(ValueError):
        analyse_root_causes(
            {"resources": []},
            {"findings": []}
        )


def test_invalid_detection_report_is_rejected():
    with pytest.raises(ValueError):
        analyse_root_causes(
            make_map(),
            {}
        )


def test_diagnosis_report_can_be_saved(tmp_path):
    result = analyse_root_causes(
        make_map([
            {"type": "S3Bucket", "id": "bucket-1"}
        ]),
        {"findings": [make_finding()]}
    )

    output_path = tmp_path / "diagnosis" / "report.json"

    save_diagnosis_report(result, output_path)

    with output_path.open() as file:
        saved = json.load(file)

    assert saved["diagnosis_count"] == 1
