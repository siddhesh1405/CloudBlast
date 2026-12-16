
import pytest

from detection.network_detector import detect_network_issues
from detection.security_detector import detect_security_issues


def network_map(route_tables=None, subnets=None):
    return {
        "resources": (subnets or []) + (route_tables or []),
        "dependencies": []
    }


def test_blackhole_route_is_detected():
    dependency_map = network_map(route_tables=[
        {
            "id": "rtb-1",
            "type": "RouteTable",
            "associations": [],
            "routes": [
                {
                    "destination": "0.0.0.0/0",
                    "target": "igw-1",
                    "state": "blackhole"
                }
            ]
        }
    ])

    findings = detect_network_issues(dependency_map)

    assert any(
        item["code"] == "BLACKHOLE_ROUTE"
        and item["severity"] == "HIGH"
        for item in findings
    )


def test_subnet_without_effective_route_table_is_detected():
    dependency_map = network_map(subnets=[
        {"id": "subnet-1", "type": "Subnet"}
    ])

    findings = detect_network_issues(dependency_map)

    assert any(
        item["code"] == "NO_EFFECTIVE_ROUTE_TABLE"
        for item in findings
    )


def test_private_subnet_without_internet_route_is_informational():
    dependency_map = network_map(
        subnets=[{"id": "subnet-1", "type": "Subnet"}],
        route_tables=[{
            "id": "rtb-1",
            "type": "RouteTable",
            "is_main": True,
            "associations": [],
            "routes": [
                {
                    "destination": "10.0.0.0/16",
                    "target": "local",
                    "state": "active"
                }
            ]
        }]
    )

    findings = detect_network_issues(dependency_map)

    finding = next(
        item for item in findings
        if item["code"] == "NO_ACTIVE_INTERNET_DEFAULT_ROUTE"
    )

    assert finding["severity"] == "INFO"
    assert finding["evidence"]["internet_access_expected"] is False


def test_expected_public_subnet_without_internet_route_is_medium():
    dependency_map = network_map(
        subnets=[{"id": "subnet-1", "type": "Subnet"}],
        route_tables=[{
            "id": "rtb-1",
            "type": "RouteTable",
            "is_main": True,
            "associations": [],
            "routes": []
        }]
    )

    findings = detect_network_issues(
        dependency_map,
        expected_internet_subnet_ids=["subnet-1"]
    )

    finding = next(
        item for item in findings
        if item["code"] == "NO_ACTIVE_INTERNET_DEFAULT_ROUTE"
    )

    assert finding["severity"] == "MEDIUM"


def test_active_ipv4_internet_route_is_not_flagged():
    dependency_map = network_map(
        subnets=[{"id": "subnet-1", "type": "Subnet"}],
        route_tables=[{
            "id": "rtb-1",
            "type": "RouteTable",
            "is_main": True,
            "associations": [],
            "routes": [
                {
                    "destination": "0.0.0.0/0",
                    "target": "igw-1",
                    "state": "active"
                }
            ]
        }]
    )

    findings = detect_network_issues(dependency_map)

    assert not any(
        item["code"] == "NO_ACTIVE_INTERNET_DEFAULT_ROUTE"
        for item in findings
    )


def test_active_ipv6_internet_route_is_not_flagged():
    dependency_map = network_map(
        subnets=[{"id": "subnet-1", "type": "Subnet"}],
        route_tables=[{
            "id": "rtb-1",
            "type": "RouteTable",
            "is_main": True,
            "associations": [],
            "routes": [
                {
                    "destination": "::/0",
                    "target": "igw-1",
                    "state": "active"
                }
            ]
        }]
    )

    findings = detect_network_issues(dependency_map)

    assert not any(
        item["code"] == "NO_ACTIVE_INTERNET_DEFAULT_ROUTE"
        for item in findings
    )


def security_map(rules):
    return {
        "resources": [{
            "id": "sg-1",
            "type": "SecurityGroup",
            "name": "test-group",
            "inbound_rules": rules,
            "outbound_rules": []
        }],
        "dependencies": []
    }


def test_public_ssh_access_is_high_severity():
    dependency_map = security_map([{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }])

    findings = detect_security_issues(dependency_map)

    finding = next(
        item for item in findings
        if item["code"] == "PUBLIC_SSH_ACCESS"
    )

    assert finding["severity"] == "HIGH"
    assert finding["resource_id"] == "sg-1"
    assert "0.0.0.0/0" in finding["evidence"]["sources"]


def test_public_rdp_access_is_high_severity():
    dependency_map = security_map([{
        "IpProtocol": "tcp",
        "FromPort": 3389,
        "ToPort": 3389,
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}]
    }])

    findings = detect_security_issues(dependency_map)

    assert any(
        item["code"] == "PUBLIC_RDP_ACCESS"
        and item["severity"] == "HIGH"
        for item in findings
    )


def test_public_all_traffic_rule_is_critical():
    dependency_map = security_map([{
        "IpProtocol": "-1",
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }])

    findings = detect_security_issues(dependency_map)

    assert any(
        item["code"] == "WORLD_OPEN_ALL_TRAFFIC"
        and item["severity"] == "CRITICAL"
        for item in findings
    )


def test_public_non_management_port_is_medium():
    dependency_map = security_map([{
        "IpProtocol": "tcp",
        "FromPort": 8080,
        "ToPort": 8080,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }])

    findings = detect_security_issues(dependency_map)

    assert any(
        item["code"] == "PUBLIC_INBOUND_PORT"
        and item["severity"] == "MEDIUM"
        for item in findings
    )


def test_restricted_ssh_source_is_not_flagged():
    dependency_map = security_map([{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "192.0.2.10/32"}]
    }])

    findings = detect_security_issues(dependency_map)

    assert findings == []


def test_no_security_group_rules_returns_no_findings():
    dependency_map = security_map([])

    assert detect_security_issues(dependency_map) == []


def test_invalid_network_input_is_rejected():
    with pytest.raises(ValueError):
        detect_network_issues({"resources": "invalid"})


def test_invalid_security_input_is_rejected():
    with pytest.raises(ValueError):
        detect_security_issues({"resources": "invalid"})
