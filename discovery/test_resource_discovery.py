
from resource_discovery import analyse_security_group_rule_changes
from resource_discovery import (
    analyse_security_group_rule_changes,
    analyse_security_group_impact,
    classify_security_group_changes
)
import pytest
import resource_discovery
def test_added_inbound_rule():
    current = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    proposed = {
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }
        ],
        "IpPermissionsEgress": []
    }

    result = analyse_security_group_rule_changes(current, proposed)

    assert len(result) == 1
    assert result[0]["change_type"] == "added"
    assert result[0]["direction"] == "inbound"


def test_removed_inbound_rule():
    rule = {
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "10.0.0.0/24"}]
    }

    current = {
        "IpPermissions": [rule],
        "IpPermissionsEgress": []
    }

    proposed = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    result = analyse_security_group_rule_changes(current, proposed)

    assert len(result) == 1
    assert result[0]["change_type"] == "removed"
    assert result[0]["direction"] == "inbound"


def test_added_outbound_rule():
    current = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    proposed = {
        "IpPermissions": [],
        "IpPermissionsEgress": [
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }
        ]
    }

    result = analyse_security_group_rule_changes(current, proposed)

    assert len(result) == 1
    assert result[0]["change_type"] == "added"
    assert result[0]["direction"] == "outbound"


def test_removed_outbound_rule():
    rule = {
        "IpProtocol": "tcp",
        "FromPort": 443,
        "ToPort": 443,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }

    current = {
        "IpPermissions": [],
        "IpPermissionsEgress": [rule]
    }

    proposed = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    result = analyse_security_group_rule_changes(current, proposed)

    assert len(result) == 1
    assert result[0]["change_type"] == "removed"
    assert result[0]["direction"] == "outbound"


def test_no_rule_changes():
    rules = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    result = analyse_security_group_rule_changes(rules, rules)

    assert result == []


def test_security_group_impact_detects_added_inbound_rule():
    dependency_map = {
        "resources": [
            {
                "id": "sg-1",
                "type": "SecurityGroup",
                "inbound_rules": [],
                "outbound_rules": []
            }
        ],
        "dependencies": []
    }

    proposed_rules = {
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }
        ],
        "IpPermissionsEgress": []
    }

    result = analyse_security_group_impact(
        dependency_map,
        "sg-1",
        proposed_rules
    )

    assert result["security_group_id"] == "sg-1"
    assert result["change_count"] == 1
    assert result["rule_changes"][0]["change_type"] == "added"
    assert result["rule_changes"][0]["direction"] == "inbound"


def test_security_group_impact_no_changes():
    dependency_map = {
        "resources": [
            {
                "id": "sg-1",
                "type": "SecurityGroup",
                "inbound_rules": [],
                "outbound_rules": []
            }
        ],
        "dependencies": []
    }

    proposed_rules = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    result = analyse_security_group_impact(
        dependency_map,
        "sg-1",
        proposed_rules
    )

    assert result["change_count"] == 0
    assert result["rule_changes"] == []


def test_security_group_impact_invalid_resource():
    dependency_map = {
        "resources": [
            {
                "id": "vpc-1",
                "type": "VPC"
            }
        ],
        "dependencies": []
    }

    proposed_rules = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    with pytest.raises(ValueError):
        analyse_security_group_impact(
            dependency_map,
            "vpc-1",
            proposed_rules
        )


def test_classify_security_group_added_rule():
    rule_changes = [{
        "change_type": "added",
        "direction": "inbound",
        "rule": {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443},
        "potential_impact": "New inbound rule"
    }]

    result = classify_security_group_changes(rule_changes)

    assert result[0]["operation"] == "ADD"


def test_classify_security_group_removed_rule():
    rule_changes = [{
        "change_type": "removed",
        "direction": "outbound",
        "rule": {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80},
        "potential_impact": "Removed outbound rule"
    }]

    result = classify_security_group_changes(rule_changes)

    assert result[0]["operation"] == "DELETE"


def test_classify_security_group_no_changes():
    result = classify_security_group_changes([])

    assert result == []



def test_classify_security_group_modified_rule():
    rule_changes = [
        {
            "change_type": "removed",
            "direction": "inbound",
            "rule": {
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80
            },
            "potential_impact": "Old inbound rule removed"
        },
        {
            "change_type": "added",
            "direction": "inbound",
            "rule": {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443
            },
            "potential_impact": "New inbound rule added"
        }
    ]

    result = classify_security_group_changes(rule_changes)

    assert len(result) == 1
    assert result[0]["operation"] == "MODIFY"
    assert result[0]["old_rule"]["FromPort"] == 80
    assert result[0]["new_rule"]["FromPort"] == 443

def test_security_group_change_impact_combines_analyses(monkeypatch):
    dependency_map = {"resources": [], "dependencies": []}
    security_group_id = "sg-test123"
    proposed_rules = {
        "IpPermissions": [],
        "IpPermissionsEgress": []
    }

    expected_dependency_impact = ["affected-resource"]
    expected_security_group_analysis = {
        "security_group_id": security_group_id,
        "change_count": 1,
        "rule_changes": []
    }

    def mock_dependency_analysis(dependency_map, changed_resource_id):
        return expected_dependency_impact

    def mock_security_group_analysis(
        dependency_map,
        sg_id,
        rules
    ):
        return expected_security_group_analysis

    monkeypatch.setattr(
        resource_discovery,
        "analyse_resource_impact",
        mock_dependency_analysis
    )

    monkeypatch.setattr(
        resource_discovery,
        "analyse_security_group_impact",
        mock_security_group_analysis
    )

    result = resource_discovery.analyse_security_group_change_impact(
        dependency_map,
        security_group_id,
        proposed_rules
    )

    assert result["security_group_id"] == security_group_id
    assert result["dependency_impact"] == expected_dependency_impact
    assert result["security_group_analysis"] == expected_security_group_analysis


def test_security_group_attached_to_network_interface():
    from resource_discovery import build_dependency_map

    vpc = {
        "VpcId": "vpc-test",
        "CidrBlock": "10.0.0.0/16",
        "State": "available"
    }

    network_interfaces = [{
        "NetworkInterfaceId": "eni-test",
        "VpcId": "vpc-test",
        "SubnetId": "subnet-test",
        "PrivateIpAddress": "10.0.1.10",
        "Status": "available",
        "Groups": [{
            "GroupId": "sg-test",
            "GroupName": "cloudblast-sg"
        }]
    }]

    dependency_map = build_dependency_map(
        vpc,
        [],
        [],
        [],
        [{
            "GroupId": "sg-test",
            "GroupName": "cloudblast-sg",
            "VpcId": "vpc-test",
            "IpPermissions": [],
            "IpPermissionsEgress": []
        }],
        network_interfaces
    )

    relationship = next(
        dependency for dependency in dependency_map["dependencies"]
        if dependency["source"] == "sg-test"
        and dependency["target"] == "eni-test"
    )

    assert relationship["relationship"] == "attached_to"
    assert relationship["source_type"] == "SecurityGroup"
    assert relationship["target_type"] == "NetworkInterface"

def test_security_group_belongs_to_vpc_without_network_interfaces():
    from resource_discovery import build_dependency_map

    vpc = {
        "VpcId": "vpc-test",
        "CidrBlock": "10.0.0.0/16",
        "State": "available"
    }

    security_groups = [
        {
            "GroupId": "sg-test",
            "GroupName": "cloudblast-sg",
            "VpcId": "vpc-test",
            "IpPermissions": [],
            "IpPermissionsEgress": []
        }
    ]

    dependency_map = build_dependency_map(
        vpc,
        [],
        [],
        [],
        security_groups,
        []
    )

    relationship = next(
        dependency for dependency in dependency_map["dependencies"]
        if dependency["source"] == "sg-test"
        and dependency["target"] == "vpc-test"
        and dependency["relationship"] == "belongs_to"
    )

    assert relationship["source_type"] == "SecurityGroup"
    assert relationship["target_type"] == "VPC"


def test_ipv6_route_to_internet_gateway_dependency():
    from resource_discovery import build_dependency_map

    vpc = {
        "VpcId": "vpc-test",
        "CidrBlock": "10.0.0.0/16",
        "State": "available"
    }

    route_tables = [{
        "RouteTableId": "rtb-test",
        "VpcId": "vpc-test",
        "Associations": [],
        "Routes": [{
            "DestinationIpv6CidrBlock": "::/0",
            "GatewayId": "igw-test",
            "State": "active"
        }]
    }]

    dependency_map = build_dependency_map(
        vpc,
        [],
        [{"InternetGatewayId": "igw-test", "Attachments": []}],
        route_tables,
        [],
        []
    )

    relationship = next(
        dependency for dependency in dependency_map["dependencies"]
        if dependency["source"] == "rtb-test"
        and dependency["target"] == "igw-test"
        and dependency["relationship"] == "routes_to"
    )

    assert relationship["destination"] == "::/0"
    assert relationship["source_type"] == "RouteTable"
    assert relationship["target_type"] == "InternetGateway"

def test_subnet_ipv4_internet_route():
    from resource_discovery import analyse_subnet_internet_routes

    dependency_map = {
        "resources": [
            {
                "type": "Subnet",
                "id": "subnet-123",
            },
            {
                "type": "RouteTable",
                "id": "rtb-123",
                "is_main": True,
                "associations": [],
                "routes": [
                    {
                        "destination": "0.0.0.0/0",
                        "target": "igw-123",
                        "state": "active",
                    }
                ],
            },
        ],
        "dependencies": [],
    }

    results = analyse_subnet_internet_routes(dependency_map)

    assert results[0]["ipv4_internet_route"] is True
    assert results[0]["ipv6_internet_route"] is False
    assert results[0]["internet_route"] is True


def test_subnet_ipv6_internet_route():
    from resource_discovery import analyse_subnet_internet_routes

    dependency_map = {
        "resources": [
            {
                "type": "Subnet",
                "id": "subnet-123",
            },
            {
                "type": "RouteTable",
                "id": "rtb-123",
                "is_main": True,
                "associations": [],
                "routes": [
                    {
                        "destination": "::/0",
                        "target": "igw-123",
                        "state": "active",
                    }
                ],
            },
        ],
        "dependencies": [],
    }

    results = analyse_subnet_internet_routes(dependency_map)

    assert results[0]["ipv4_internet_route"] is False
    assert results[0]["ipv6_internet_route"] is True
    assert results[0]["internet_route"] is True

def test_subnet_inactive_ipv6_route():
    from resource_discovery import analyse_subnet_internet_routes

    dependency_map = {
        "resources": [
            {
                "type": "Subnet",
                "id": "subnet-123",
            },
            {
                "type": "RouteTable",
                "id": "rtb-123",
                "is_main": True,
                "associations": [],
                "routes": [
                    {
                        "destination": "::/0",
                        "target": "igw-123",
                        "state": "blackhole",
                    }
                ],
            },
        ],
        "dependencies": [],
    }

    results = analyse_subnet_internet_routes(dependency_map)

    assert results[0]["ipv4_internet_route"] is False
    assert results[0]["ipv6_internet_route"] is False
    assert results[0]["internet_route"] is False

def test_subnet_egress_only_ipv6_route():
    from resource_discovery import analyse_subnet_internet_routes

    dependency_map = {
        "resources": [
            {
                "type": "Subnet",
                "id": "subnet-123",
            },
            {
                "type": "RouteTable",
                "id": "rtb-123",
                "is_main": True,
                "associations": [],
                "routes": [
                    {
                        "destination": "::/0",
                        "target": "eigw-123",
                        "state": "active",
                    }
                ],
            },
        ],
        "dependencies": [],
    }

    results = analyse_subnet_internet_routes(dependency_map)

    assert results[0]["ipv4_internet_route"] is False
    assert results[0]["ipv6_internet_route"] is False
    assert results[0]["internet_route"] is False