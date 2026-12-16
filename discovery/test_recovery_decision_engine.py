import json

import pytest

from recovery.recovery_decision_engine import (
    generate_recovery_decisions,
    save_recovery_decisions
)


def make_diagnosis(
    finding_code="VERSIONING_DISABLED",
    finding_id="F-1",
    severity="INFO",
    confidence="LOW"
):
    return {
        "diagnosis_id": "DIA-001",
        "confidence": {"level": confidence},
        "evidence": [
            {
                "finding_id": finding_id,
                "code": finding_code,
                "severity": severity,
                "resource_id": "bucket-1",
                "resource_type": "S3Bucket"
            }
        ]
    }


def make_report(diagnoses=None):
    return {"diagnoses": diagnoses or []}


def test_versioning_finding_generates_recovery_proposal():
    result = generate_recovery_decisions(
        make_report([
            make_diagnosis()
        ])
    )

    assert result["summary"]["total_decisions"] == 1

    decision = result["decisions"][0]

    assert decision["status"] == "PROPOSED"
    assert decision["action"]["type"] == "ENABLE_S3_VERSIONING"
    assert decision["risk"] == "MEDIUM"
    assert decision["approval"]["approval_required"] is True
    assert decision["approval"]["execution_enabled"] is False


def test_recovery_decisions_are_recommendation_only():
    result = generate_recovery_decisions(
        make_report([make_diagnosis()])
    )

    assert result["mode"] == "recommendation_only"
    assert result["read_only"] is True
    assert result["summary"]["execution_enabled"] is False


def test_unsupported_finding_does_not_invent_action():
    result = generate_recovery_decisions(
        make_report([
            make_diagnosis("UNKNOWN_FINDING")
        ])
    )

    decision = result["decisions"][0]

    assert decision["status"] == "NO_SUPPORTED_ACTION"
    assert decision["action"] is None
    assert decision["risk"] == "UNASSESSED"


def test_public_s3_policy_requires_approval():
    result = generate_recovery_decisions(
        make_report([
            make_diagnosis(
                "PUBLIC_BUCKET_POLICY",
                severity="CRITICAL",
                confidence="MEDIUM"
            )
        ])
    )

    decision = result["decisions"][0]

    assert decision["risk"] == "HIGH"
    assert decision["approval"]["approval_required"] is True
    assert decision["approval"]["execution_enabled"] is False


def test_blackhole_route_proposal_includes_rollback_and_validation():
    result = generate_recovery_decisions(
        make_report([
            make_diagnosis(
                "BLACKHOLE_ROUTE",
                finding_id="F-ROUTE",
                severity="HIGH"
            )
        ])
    )

    action = result["decisions"][0]["action"]

    assert action["rollback_strategy"]
    assert len(action["preconditions"]) > 0
    assert len(action["validation_steps"]) > 0


def test_decisions_are_sorted_by_risk():
    diagnoses = [
        make_diagnosis(
            "VERSIONING_DISABLED",
            "F-INFO"
        ),
        make_diagnosis(
            "BLACKHOLE_ROUTE",
            "F-HIGH",
            severity="HIGH"
        )
    ]

    result = generate_recovery_decisions(
        make_report(diagnoses)
    )

    assert result["decisions"][0]["risk"] == "HIGH"
    assert result["decisions"][1]["risk"] == "MEDIUM"


def test_decision_id_is_stable():
    report = make_report([make_diagnosis()])

    first = generate_recovery_decisions(report)
    second = generate_recovery_decisions(report)

    assert (
        first["decisions"][0]["decision_id"]
        == second["decisions"][0]["decision_id"]
    )


def test_empty_diagnosis_report_returns_empty_decisions():
    result = generate_recovery_decisions(make_report())

    assert result["summary"]["total_decisions"] == 0
    assert result["decisions"] == []
    assert result["summary"]["execution_enabled"] is False


def test_invalid_diagnosis_report_is_rejected():
    with pytest.raises(ValueError):
        generate_recovery_decisions({})


def test_non_recommendation_mode_is_rejected():
    with pytest.raises(ValueError):
        generate_recovery_decisions(
            make_report(),
            policy={"mode": "automatic"}
        )


def test_invalid_policy_is_rejected():
    with pytest.raises(ValueError):
        generate_recovery_decisions(
            make_report(),
            policy="automatic"
        )


def test_report_can_be_saved(tmp_path):
    result = generate_recovery_decisions(
        make_report([make_diagnosis()])
    )

    output_path = tmp_path / "recovery" / "decisions.json"

    save_recovery_decisions(result, output_path)

    with output_path.open() as file:
        saved = json.load(file)

    assert saved["summary"]["total_decisions"] == 1
    assert saved["mode"] == "recommendation_only"


def test_policy_version_is_recorded_in_recovery_report():
    from recovery.recovery_decision_engine import POLICY_VERSION
    result = generate_recovery_decisions(make_report([make_diagnosis()]))
    assert result["policy_version"] == POLICY_VERSION
    assert result["decisions"][0]["policy_version"] == POLICY_VERSION
    assert result["decisions"][0]["created_at"]


def test_unsupported_finding_also_records_policy_version():
    from recovery.recovery_decision_engine import POLICY_VERSION
    result = generate_recovery_decisions(
        make_report([make_diagnosis("UNSUPPORTED_CODE")])
    )
    assert result["decisions"][0]["policy_version"] == POLICY_VERSION
