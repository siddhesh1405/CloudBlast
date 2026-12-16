import json

import pytest

from detection.detection_engine import (
    run_detection,
    save_detection_report,
    load_detection_report,
)


def sample_dependency_map():
    return {
        "resources": [
            {
                "type": "VPC",
                "id": "vpc-001"
            },
            {
                "type": "Subnet",
                "id": "subnet-001"
            },
            {
                "type": "InternetGateway",
                "id": "igw-001"
            },
            {
                "type": "RouteTable",
                "id": "rtb-001",
                "is_main": False,
                "associations": ["subnet-001"],
                "routes": [
                    {
                        "destination": "0.0.0.0/0",
                        "target": "igw-001",
                        "state": "blackhole"
                    }
                ]
            },
            {
                "type": "SecurityGroup",
                "id": "sg-001",
                "inbound_rules": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [
                            {"CidrIp": "0.0.0.0/0"}
                        ],
                        "Ipv6Ranges": []
                    }
                ],
                "outbound_rules": []
            }
        ],
        "dependencies": [
            {
                "source": "subnet-001",
                "source_type": "Subnet",
                "target": "vpc-001",
                "target_type": "VPC",
                "relationship": "belongs_to"
            },
            {
                "source": "igw-001",
                "source_type": "InternetGateway",
                "target": "vpc-001",
                "target_type": "VPC",
                "relationship": "attached_to"
            },
            {
                "source": "rtb-001",
                "source_type": "RouteTable",
                "target": "subnet-001",
                "target_type": "Subnet",
                "relationship": "associated_with"
            },
            {
                "source": "rtb-001",
                "source_type": "InternetGateway",
                "target": "igw-001",
                "target_type": "InternetGateway",
                "relationship": "routes_to"
            }
        ]
    }


def test_combines_network_and_security_findings():
    report = run_detection(sample_dependency_map())

    codes = {finding["code"] for finding in report["findings"]}

    assert "BLACKHOLE_ROUTE" in codes
    assert "PUBLIC_SSH_ACCESS" in codes


def test_findings_are_sorted_by_severity():
    report = run_detection(sample_dependency_map())

    severities = [
        finding["severity"]
        for finding in report["findings"]
    ]

    expected_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4
    }

    assert severities == sorted(
        severities,
        key=lambda severity: expected_order[severity]
    )


def test_summary_counts_findings():
    report = run_detection(sample_dependency_map())

    summary = report["summary"]

    assert summary["total_findings"] == len(report["findings"])
    assert summary["by_severity"]["HIGH"] >= 1
    assert summary["critical_or_high"] >= 1
    assert summary["resources_with_findings"] >= 1


def test_impact_is_attached_to_findings():
    report = run_detection(sample_dependency_map())

    for finding in report["findings"]:
        assert "impact" in finding
        assert finding["impact"]["status"] in {
            "analysed",
            "unavailable"
        }


def test_impact_can_be_disabled():
    report = run_detection(
        sample_dependency_map(),
        include_impact=False
    )

    for finding in report["findings"]:
        assert finding["impact"]["status"] == "not_requested"


def test_report_is_read_only():
    report = run_detection(sample_dependency_map())

    assert report["read_only"] is True


def test_report_can_be_saved_and_loaded(tmp_path):
    report = run_detection(sample_dependency_map())
    report_path = tmp_path / "reports" / "detection_report.json"

    saved_path = save_detection_report(report, report_path)
    loaded_report = load_detection_report(saved_path)

    assert loaded_report["summary"] == report["summary"]
    assert loaded_report["findings"] == report["findings"]


def test_invalid_dependency_map_is_rejected():
    with pytest.raises(ValueError):
        run_detection({"resources": []})


def test_invalid_report_is_rejected():
    with pytest.raises(ValueError):
        save_detection_report(
            {"schema_version": 999, "findings": []},
            "unused.json"
        )


def test_report_json_is_valid(tmp_path):
    report = run_detection(sample_dependency_map())
    report_path = tmp_path / "report.json"

    save_detection_report(report, report_path)

    with report_path.open(encoding="utf-8") as file:
        loaded = json.load(file)

    assert loaded["engine"] == "CloudBlast Unified Detection Engine"
