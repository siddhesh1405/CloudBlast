
import pytest

from detection.ec2_detector import detect_ec2_issues
from detection.s3_detector import detect_s3_issues


def test_running_healthy_ec2_has_no_findings():
    data = {"resources": [{
        "type": "EC2Instance",
        "id": "i-001",
        "state": "running",
        "system_status": "ok",
        "instance_status": "ok"
    }]}

    assert detect_ec2_issues(data) == []


def test_stopped_ec2_is_informational():
    data = {"resources": [{
        "type": "EC2Instance",
        "id": "i-002",
        "state": "stopped"
    }]}

    findings = detect_ec2_issues(data)

    assert len(findings) == 1
    assert findings[0]["severity"] == "INFO"
    assert findings[0]["code"] == "INSTANCE_STOPPED"


def test_impaired_system_status_is_critical():
    data = {"resources": [{
        "type": "EC2Instance",
        "id": "i-003",
        "state": "running",
        "system_status": "impaired",
        "instance_status": "ok"
    }]}

    findings = detect_ec2_issues(data)

    assert findings[0]["severity"] == "CRITICAL"


def test_impaired_instance_status_is_high():
    data = {"resources": [{
        "type": "EC2Instance",
        "id": "i-004",
        "state": "running",
        "system_status": "ok",
        "instance_status": "impaired"
    }]}

    findings = detect_ec2_issues(data)

    assert findings[0]["severity"] == "HIGH"


def test_terminated_instance_is_ignored():
    data = {"resources": [{
        "type": "EC2Instance",
        "id": "i-005",
        "state": "terminated"
    }]}

    assert detect_ec2_issues(data) == []


def test_public_s3_policy_is_critical():
    data = {"resources": [{
        "type": "S3Bucket",
        "id": "example-bucket",
        "policy_status": {"IsPublic": True}
    }]}

    findings = detect_s3_issues(data)

    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["code"] == "PUBLIC_BUCKET_POLICY"


def test_public_s3_acl_is_high():
    data = {"resources": [{
        "type": "S3Bucket",
        "id": "example-bucket",
        "acl": [{
            "Grantee": {
                "Type": "Group",
                "URI": (
                    "http://acs.amazonaws.com/groups/global/AllUsers"
                )
            },
            "Permission": "READ"
        }]
    }]}

    findings = detect_s3_issues(data)

    assert any(
        finding["code"] == "PUBLIC_BUCKET_ACL"
        and finding["severity"] == "HIGH"
        and finding["evidence"]["public_grants"] == [{
            "grantee_uri": "http://acs.amazonaws.com/groups/global/AllUsers",
            "permission": "READ"
        }]
        for finding in findings
    )


def test_missing_public_access_block_is_medium():
    data = {"resources": [{
        "type": "S3Bucket",
        "id": "example-bucket",
        "public_access_block": {"status": "missing"}
    }]}

    findings = detect_s3_issues(data)

    assert findings[0]["severity"] == "MEDIUM"


def test_missing_encryption_is_medium():
    data = {"resources": [{
        "type": "S3Bucket",
        "id": "example-bucket",
        "encryption": {"status": "missing"}
    }]}

    findings = detect_s3_issues(data)

    assert findings[0]["severity"] == "MEDIUM"


def test_disabled_versioning_is_informational():
    data = {"resources": [{
        "type": "S3Bucket",
        "id": "example-bucket",
        "versioning": {"status": "Disabled"}
    }]}

    findings = detect_s3_issues(data)

    assert findings[0]["severity"] == "INFO"


def test_suspended_versioning_is_reported_with_actual_evidence():
    findings = detect_s3_issues({"resources":[{"type":"S3Bucket","id":"b-1",
        "versioning":{"status":"Suspended"}}]})
    finding = next(x for x in findings if x["code"] == "VERSIONING_DISABLED")
    assert finding["severity"] == "INFO"
    assert finding["evidence"] == {"versioning_status":"Suspended"}
    assert "suspended" in finding["description"]


def test_unavailable_versioning_is_not_reported_as_disabled():
    assert detect_s3_issues({"resources":[{"type":"S3Bucket","id":"b-1",
        "versioning":{"status":"unavailable"}}]}) == []


def test_healthy_s3_bucket_has_no_findings():
    data = {"resources": [{
        "type": "S3Bucket",
        "id": "example-bucket",
        "policy_status": {"IsPublic": False},
        "acl": [],
        "public_access_block": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        },
        "encryption": {
            "Rules": [{
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "AES256"
                }
            }]
        },
        "versioning": {"status": "Enabled"}
    }]}

    assert detect_s3_issues(data) == []


def test_invalid_ec2_input_is_rejected():
    with pytest.raises(ValueError):
        detect_ec2_issues(None)


def test_invalid_s3_input_is_rejected():
    with pytest.raises(ValueError):
        detect_s3_issues(None)
