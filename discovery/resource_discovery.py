import boto3
import json
import os
AWS_PROFILE = os.getenv("AWS_PROFILE") or os.getenv("AWS_DEFAULT_PROFILE")
AWS_REGION = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "eu-north-1"

VPC_ID = "vpc-0e2029427b6d671a7"

#AWS Session Creation
def create_aws_session():
    """Create a boto3 session using the specified AWS profile and region."""
    kwargs = {"region_name": AWS_REGION}
    if AWS_PROFILE:
        kwargs["profile_name"] = AWS_PROFILE
    session = boto3.Session(**kwargs)
    return session


# VPC Discovery
def discover_vpc(session):
    """Discover the CloudBlast VPC."""
    ec2 = session.client("ec2")
    response = ec2.describe_vpcs(VpcIds=[VPC_ID])
    vpcs = response["Vpcs"]
    if not vpcs:
        print(f"No VPC found with ID '{VPC_ID}'")
        return None
    vpc = vpcs[0]

    return vpc


# Subnet Discovery
def discover_subnets(session, vpc_id):
    """Discover subnets in the specified VPC."""
    ec2 = session.client("ec2")
    response = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    subnets = response["Subnets"]
    if not subnets:
        print(f"No subnets found in VPC '{vpc_id}'")
        return []

    return subnets

# Internet Gateway Discovery
def discover_internet_gateways(session, vpc_id):
    """Discover internet gateways attached to the specified VPC."""
    ec2 = session.client("ec2")
    response = ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}])
    internet_gateways = response["InternetGateways"]

    if not internet_gateways:
        print(f"No internet gateways found attached to VPC '{vpc_id}'")
        return []

    return internet_gateways

# Route Table Discovery
def discover_route_tables(session, vpc_id):
    """Discover route tables and their associations and routes."""
    ec2 = session.client("ec2")

    response = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )

    route_tables = response["RouteTables"]

    if not route_tables:
        print(f"No route tables found in VPC '{vpc_id}'")
        return []

    for route_table in route_tables:



        for route in route_table.get("Routes", []):
            destination = (
                route.get("DestinationCidrBlock")
                or route.get("DestinationIpv6CidrBlock")
                or route.get("DestinationPrefixListId")
            )

            target = (
                route.get("GatewayId")
                or route.get("NatGatewayId")
                or route.get("TransitGatewayId")
                or route.get("NetworkInterfaceId")
                or route.get("VpcPeeringConnectionId")
                or route.get("InstanceId")
                or route.get("EgressOnlyInternetGatewayId")
                or route.get("LocalGatewayId")
                or "unknown"
            )




        print()

    return route_tables

def discover_security_groups(session, vpc_id):
    """Discover security groups and their inbound/outbound rules."""
    ec2 = session.client("ec2")

    response = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )

    security_groups = response["SecurityGroups"]

    if not security_groups:
        print(f"No security groups found in VPC '{vpc_id}'")
        return []

    return security_groups

def discover_network_interfaces(session, vpc_id):
    """Discover network interfaces and their attached security groups."""
    ec2 = session.client("ec2")

    response = ec2.describe_network_interfaces(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]}
        ]
    )

    network_interfaces = response["NetworkInterfaces"]

    if not network_interfaces:
        print(f"No network interfaces found in VPC '{vpc_id}'")
        return []

    return network_interfaces


def build_dependency_map(
    vpc, subnets, internet_gateways, route_tables,
    security_groups, network_interfaces
):
    """Build a dependency map between discovered AWS resources."""
    dependency_map = {
       "resources": [],
       "dependencies": []
    }

    dependency_map["resources"].append({

        "type": "VPC",
        "id": vpc["VpcId"],
        "cidr": vpc["CidrBlock"],
        "state": vpc["State"]
    })

    #subnets and their dependencies
    for subnet in subnets:
        dependency_map["resources"].append({
            "type": "Subnet",
            "id": subnet["SubnetId"],
            "cidr": subnet["CidrBlock"],
            "state": subnet["State"]
        })
        dependency_map["dependencies"].append({
            "source": subnet["SubnetId"],
            "source_type": "Subnet",
            "target": vpc["VpcId"],
            "target_type": "VPC",
            "relationship": "belongs_to"
        })

    #internet gateways and their dependencies
    for igw in internet_gateways:
        dependency_map["resources"].append({
                "type": "InternetGateway",
                "id": igw["InternetGatewayId"],
            })
        dependency_map["dependencies"].append({
                "source": igw["InternetGatewayId"],
                "source_type": "InternetGateway",
                "target": vpc["VpcId"],
                "target_type": "VPC",
                "relationship": "attached_to"
})

            # Route tables and their dependencies
    for route_table in route_tables:
        route_table_id = route_table["RouteTableId"]

        dependency_map["resources"].append({
    "type": "RouteTable",
    "id": route_table_id,
    "vpc_id": route_table["VpcId"],
    "is_main": any(
    association.get("Main", False)
    for association in route_table.get("Associations", [])
),
    "associations": [

        association.get("SubnetId")
        for association in route_table.get("Associations", [])
        if association.get("SubnetId")
    ],
    "routes": [
        {
            "destination": (
                route.get("DestinationCidrBlock")
                or route.get("DestinationIpv6CidrBlock")
                or route.get("DestinationPrefixListId")
            ),
            "target": (
                route.get("GatewayId")
                or route.get("NatGatewayId")
                or route.get("TransitGatewayId")
                or route.get("NetworkInterfaceId")
                or route.get("VpcPeeringConnectionId")
                or route.get("InstanceId")
                or route.get("EgressOnlyInternetGatewayId")
                or route.get("LocalGatewayId")
                or "unknown"
            ),
            "state": route.get("State")
        }
        for route in route_table.get("Routes", [])
    ]
})

        # Route table associations with subnets
        for association in route_table.get("Associations", []):
            subnet_id = association.get("SubnetId")

            if subnet_id:
                dependency_map["dependencies"].append({
                    "source": route_table_id,
                    "source_type": "RouteTable",
                    "target": subnet_id,
                    "target_type": "Subnet",
                    "relationship": "associated_with"
                })

        # Routes pointing to an Internet Gateway
        for route in route_table.get("Routes", []):
            gateway_id = route.get("GatewayId")
            destination = (
    route.get("DestinationCidrBlock")
    or route.get("DestinationIpv6CidrBlock")
)

            if gateway_id and gateway_id.startswith("igw-"):
                dependency_map["dependencies"].append({
                    "source": route_table_id,
                    "source_type": "RouteTable",
                    "target": gateway_id,
                    "target_type": "InternetGateway",
                    "relationship": "routes_to",
                    "destination": destination
                })

    # Security groups and their VPC dependencies
    for sg in security_groups:
        dependency_map["resources"].append({
            "type": "SecurityGroup",
            "id": sg["GroupId"],
            "name": sg["GroupName"],
            "inbound_rules": sg.get("IpPermissions", []),
            "outbound_rules": sg.get("IpPermissionsEgress", [])
        })

        dependency_map["dependencies"].append({
            "source": sg["GroupId"],
            "source_type": "SecurityGroup",
            "target": sg["VpcId"],
            "target_type": "VPC",
            "relationship": "belongs_to"
        })

    # Network interfaces and their Security Group dependencies
    for network_interface in network_interfaces:
        eni_id = network_interface["NetworkInterfaceId"]

        dependency_map["resources"].append({
            "type": "NetworkInterface",
            "id": eni_id,
            "vpc_id": network_interface["VpcId"],
            "subnet_id": network_interface["SubnetId"],
            "private_ip": network_interface.get("PrivateIpAddress"),
            "status": network_interface["Status"]
        })

        # Connect each Security Group to its Network Interface
        for group in network_interface.get("Groups", []):
            dependency_map["dependencies"].append({
                "source": group["GroupId"],
                "source_type": "SecurityGroup",
                "target": eni_id,
                "target_type": "NetworkInterface",
                "relationship": "attached_to"
            })

    return dependency_map

def analyse_subnet_internet_routes(dependency_map):
    """Identify subnets with active IPv4 or IPv6 default routes."""

    route_tables = [
        resource
        for resource in dependency_map["resources"]
        if resource["type"] == "RouteTable"
    ]

    subnet_results = []

    for subnet in dependency_map["resources"]:
        if subnet["type"] != "Subnet":
            continue

        subnet_id = subnet["id"]

        associated_route_tables = [
            route_table
            for route_table in route_tables
            if subnet_id in route_table.get("associations", [])
        ]

        if associated_route_tables:
            effective_route_tables = associated_route_tables
        else:
            effective_route_tables = [
                route_table
                for route_table in route_tables
                if route_table.get("is_main", False)
            ]

        ipv4_internet_route = False
        ipv6_internet_route = False

        for route_table in effective_route_tables:
            for route in route_table.get("routes", []):

                if route.get("state") != "active":
                    continue

                destination = route.get("destination")
                target = route.get("target", "")

                if destination == "0.0.0.0/0" and target.startswith("igw-"):
                    ipv4_internet_route = True

                if destination == "::/0" and target.startswith("igw-"):
                    ipv6_internet_route = True

        internet_route = (
            ipv4_internet_route or ipv6_internet_route
        )

        if not effective_route_tables:
            analysis_reason = "Unable to assess: no route table found"
        elif ipv4_internet_route and ipv6_internet_route:
            analysis_reason = "Active IPv4 and IPv6 default routes point to an Internet Gateway"
        elif ipv4_internet_route:
            analysis_reason = "Active IPv4 default route points to an Internet Gateway"
        elif ipv6_internet_route:
            analysis_reason = "Active IPv6 default route points to an Internet Gateway"
        else:
            analysis_reason = "No active IPv4 or IPv6 default route to an Internet Gateway found"

        subnet["ipv4_internet_route"] = ipv4_internet_route
        subnet["ipv6_internet_route"] = ipv6_internet_route
        subnet["internet_route"] = internet_route
        subnet["analysis_reason"] = analysis_reason

        subnet["evaluated_route_table_ids"] = [
            route_table["id"]
            for route_table in effective_route_tables
        ]

        subnet_results.append({
            "subnet_id": subnet_id,
            "ipv4_internet_route": ipv4_internet_route,
            "ipv6_internet_route": ipv6_internet_route,
            "internet_route": internet_route,
            "evaluated_route_table_ids": subnet["evaluated_route_table_ids"],
            "analysis_reason": analysis_reason,
        })

    return subnet_results


def find_direct_dependencies(dependency_map, resource_id):
    """Find resources directly connected to the specified resource."""

    connected_resources = []

    for dependency in dependency_map["dependencies"]:
        if dependency["source"] == resource_id:
            connected_resources.append({
                "resource_id": dependency["target"],
                "resource_type": dependency["target_type"],
                "relationship": dependency["relationship"]
            })

        elif dependency["target"] == resource_id:
            connected_resources.append({
                "resource_id": dependency["source"],
                "resource_type": dependency["source_type"],
                "relationship": dependency["relationship"]
            })

    return connected_resources


def find_connected_resources(dependency_map, resource_id):
    """Find all unique resources connected through multiple steps."""

    visited = {resource_id}
    connected_resources = []
    resources_to_check = [resource_id]

    while resources_to_check:
        current_id = resources_to_check.pop(0)

        for dependency in find_direct_dependencies(
            dependency_map, current_id
        ):
            connected_id = dependency["resource_id"]

            if connected_id not in visited:
                visited.add(connected_id)
                connected_resources.append(dependency)
                resources_to_check.append(connected_id)

    return connected_resources


# Defines which resources may be impacted by changes to another resource.

IMPACT_RULES = {
    "belongs_to": {
        "source_to_target": False,
        "target_to_source": True
    },
    "attached_to": {
        "source_to_target": True,
        "target_to_source": True
    },
    "associated_with": {
        "source_to_target": True,
        "target_to_source": True
    },
    "routes_to": {
        "source_to_target": False,
        "target_to_source": True
    },
    "deployed_in": {
        "source_to_target": True,
        "target_to_source": False
    },
    "uses": {
        "source_to_target": True,
        "target_to_source": True
    }
}



IMPACT_PATH_RULES = {
    "VPC": [
    ("belongs_to",),
    ("attached_to",),
    ("belongs_to", "attached_to")
],
    "InternetGateway": [
        ("routes_to",),
        ("routes_to", "associated_with")
    ],
    "RouteTable": [
        ("associated_with",)
    ],
    "SecurityGroup": [
        ("attached_to",)
    ],
    "Subnet": [
        ("associated_with",)
    ],
    "EC2Instance": [
        ("uses",),
        ("deployed_in",),
        ("belongs_to",)
    ],
    "NetworkInterface": [
        ("uses",),
        ("attached_to",)
    ]
}


def analyse_resource_impact(dependency_map, changed_resource_id):
    """Identify potential impacts using source-aware relationship paths."""

    resources = {
        resource["id"]: resource
        for resource in dependency_map["resources"]
    }

    if changed_resource_id not in resources:
        raise ValueError(
            f"Resource not found: {changed_resource_id}"
        )

    changed_resource_type = resources[changed_resource_id]["type"]

    allowed_paths = IMPACT_PATH_RULES.get(
        changed_resource_type, []
    )

    impacted_resources = []
    visited = {changed_resource_id}

    for relationship_path in allowed_paths:
        current_resources = [changed_resource_id]

        for relationship in relationship_path:
            next_resources = []

            for current_id in current_resources:
                for dependency in dependency_map["dependencies"]:

                    rule = IMPACT_RULES.get(relationship)

                    if not rule:
                        continue

                    next_id = None
                    next_type = None

                    if (
                        dependency["relationship"] == relationship
                        and dependency["source"] == current_id
                        and rule["source_to_target"]
                    ):
                        next_id = dependency["target"]
                        next_type = dependency["target_type"]

                    elif (
                        dependency["relationship"] == relationship
                        and dependency["target"] == current_id
                        and rule["target_to_source"]
                    ):
                        next_id = dependency["source"]
                        next_type = dependency["source_type"]

                    if next_id:
                        next_resources.append(next_id)

                        if next_id not in visited:
                            visited.add(next_id)

                            impacted_resources.append({
                                "resource_id": next_id,
                                "resource_type": next_type,
                                "relationship": relationship,
                                "reason": (
                                    "Potentially impacted through "
                                    f"{' -> '.join(relationship_path)}"
                                    " relationship path"
                                )
                            })

            current_resources = next_resources

            if not current_resources:
                break

    return impacted_resources




if __name__ == "__main__":
    session = create_aws_session()
    print(f"\nCloudBlast - AWS Resource Discovery ({AWS_REGION})")

    vpc = discover_vpc(session)

    if vpc:
        subnets = discover_subnets(session, vpc["VpcId"])
        internet_gateways = discover_internet_gateways(session, vpc["VpcId"])
        route_tables = discover_route_tables(session, vpc["VpcId"])
        security_groups = discover_security_groups(session, vpc["VpcId"])
        network_interfaces = discover_network_interfaces(
            session, vpc["VpcId"]
        )

        dependency_map = build_dependency_map(
            vpc,
            subnets,
            internet_gateways,
            route_tables,
            security_groups,
            network_interfaces
        )

        subnet_results = analyse_subnet_internet_routes(dependency_map)

        print("\nResources discovered:")
        print("VPCs: 1")
        print(f"Subnets: {len(subnets)}")
        print(f"Internet Gateways: {len(internet_gateways)}")
        print(f"Route Tables: {len(route_tables)}")
        print(f"Security Groups: {len(security_groups)}")
        print(f"Network Interfaces: {len(network_interfaces)}")

        print("\nSubnet Internet Route Analysis:")

        for result in subnet_results:
            print(f"Subnet: {result['subnet_id']}")

            print(
                f"  IPv4 Internet route: "
                f"{'Yes' if result['ipv4_internet_route'] else 'No'}"
            )

            print(
                f"  IPv6 Internet route: "
                f"{'Yes' if result['ipv6_internet_route'] else 'No'}"
            )

            print(
                f"  Combined Internet route: "
                f"{'Yes' if result['internet_route'] else 'No'}"
            )

            print(f"  Reason: {result['analysis_reason']}")

            print(
                f"  Route table: "
                f"{', '.join(result['evaluated_route_table_ids'])}"
            )

        with open("dependency_map.json", "w") as file:
            json.dump(dependency_map, file, indent=4)

        print("\nDependency map saved to dependency_map.json")

    else:
        print("No VPC found. Discovery stopped.")


def analyse_security_group_rule_changes(current_rules, proposed_rules):
    """
    Compare current and proposed AWS Security Group rules.

    Detects added and removed inbound and outbound rules.
    This function does not modify AWS resources.
    """

    changes = []

    rule_types = {
        "inbound": "IpPermissions",
        "outbound": "IpPermissionsEgress"
    }

    def normalise_rule(rule):
        """Create a consistent representation for comparison."""
        return json.dumps(rule, sort_keys=True)

    for direction, rule_key in rule_types.items():

        current = current_rules.get(rule_key, [])
        proposed = proposed_rules.get(rule_key, [])

        current_map = {
            normalise_rule(rule): rule for rule in current
        }

        proposed_map = {
            normalise_rule(rule): rule for rule in proposed
        }

        # Detect added rules
        for rule_key_value, rule in proposed_map.items():
            if rule_key_value not in current_map:
                changes.append({
                    "change_type": "added",
                    "direction": direction,
                    "rule": rule,
                    "potential_impact": (
                        "New traffic permission may increase "
                        "the Security Group's exposure."
                        if direction == "inbound"
                        else
                        "New outbound traffic permission may "
                        "increase communication exposure."
                    )
                })

        # Detect removed rules
        for rule_key_value, rule in current_map.items():
            if rule_key_value not in proposed_map:
                changes.append({
                    "change_type": "removed",
                    "direction": direction,
                    "rule": rule,
                    "potential_impact": (
                        "Removing this inbound permission may "
                        "prevent previously allowed connections."
                        if direction == "inbound"
                        else
                        "Removing this outbound permission may "
                        "interrupt previously allowed communication."
                    )
                })

    return changes


def analyse_security_group_impact(
    dependency_map,
    security_group_id,
    proposed_rules
):
    """
    Analyse proposed rule changes for a Security Group
    stored in the dependency map.
    """

    resources = {
        resource["id"]: resource
        for resource in dependency_map["resources"]
    }

    if security_group_id not in resources:
        raise ValueError(
            f"Security Group not found: {security_group_id}"
        )

    security_group = resources[security_group_id]

    if security_group["type"] != "SecurityGroup":
        raise ValueError(
            f"Resource is not a Security Group: {security_group_id}"
        )

    current_rules = {
        "IpPermissions": security_group.get("inbound_rules", []),
        "IpPermissionsEgress": security_group.get("outbound_rules", [])
    }

    rule_changes = analyse_security_group_rule_changes(
        current_rules,
        proposed_rules
    )

    return {
        "security_group_id": security_group_id,
        "change_count": len(rule_changes),
        "rule_changes": rule_changes
    }


def analyse_security_group_change_impact(
    dependency_map,
    security_group_id,
    proposed_rules
):
    """
    Combine dependency-based impact analysis with
    Security Group rule-change analysis.
    """

    # Keep the existing public change-analysis hook, whose result shape is
    # consumed by callers and can be adapted to the common path format there.
    dependency_impact = analyse_resource_impact(dependency_map, security_group_id)

    # Analyse the proposed Security Group rule changes.
    security_group_analysis = analyse_security_group_impact(
        dependency_map,
        security_group_id,
        proposed_rules
    )

    return {
        "security_group_id": security_group_id,
        "dependency_impact": dependency_impact,
        "security_group_analysis": security_group_analysis
    }


def classify_security_group_changes(rule_changes):
    """
    Classify Security Group rule changes as ADD, MODIFY or DELETE.

    A removed rule and an added rule are treated as MODIFY
    when they have the same direction and IP protocol, and
    there is exactly one possible match.
    """

    classified_changes = []

    added_rules = [
        change for change in rule_changes
        if change["change_type"] == "added"
    ]

    removed_rules = [
        change for change in rule_changes
        if change["change_type"] == "removed"
    ]

    matched_added = set()
    matched_removed = set()

    for removed_index, removed in enumerate(removed_rules):

        old_rule = removed["rule"]

        possible_matches = []

        for added_index, added in enumerate(added_rules):

            if added_index in matched_added:
                continue

            new_rule = added["rule"]

            same_direction = (
                removed["direction"] == added["direction"]
            )

            same_protocol = (
                old_rule.get("IpProtocol") ==
                new_rule.get("IpProtocol")
            )

            if same_direction and same_protocol:
                possible_matches.append(added_index)

        if len(possible_matches) == 1:

            added_index = possible_matches[0]
            added = added_rules[added_index]

            classified_changes.append({
                "operation": "MODIFY",
                "direction": removed["direction"],
                "old_rule": old_rule,
                "new_rule": added["rule"],
                "potential_impact": added["potential_impact"]
            })

            matched_removed.add(removed_index)
            matched_added.add(added_index)

    for index, change in enumerate(removed_rules):

        if index not in matched_removed:
            classified_changes.append({
                "operation": "DELETE",
                "direction": change["direction"],
                "rule": change["rule"],
                "potential_impact": change["potential_impact"]
            })

    for index, change in enumerate(added_rules):

        if index not in matched_added:
            classified_changes.append({
                "operation": "ADD",
                "direction": change["direction"],
                "rule": change["rule"],
                "potential_impact": change["potential_impact"]
            })

    return classified_changes
