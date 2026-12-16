
"""Read-only detection of network configuration problems."""


def _validate_dependency_map(dependency_map):
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    if not isinstance(dependency_map.get("resources"), list):
        raise ValueError("Dependency map must contain a resources list.")

    if not isinstance(dependency_map.get("dependencies"), list):
        raise ValueError("Dependency map must contain a dependencies list.")


def _finding(code, severity, resource_id, resource_type,
             title, description, evidence, recommendation):
    return {
        "finding_id": f"NETWORK-{code}-{resource_id}",
        "category": "network",
        "code": code,
        "severity": severity,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation
    }


def detect_network_issues(
    dependency_map,
    expected_internet_subnet_ids=None
):
    """
    Detect network configuration issues from a CloudBlast dependency map.

    A subnet without an internet default route is informational by default.
    If its ID is included in expected_internet_subnet_ids, it is reported
    as a medium-severity finding instead.
    """
    _validate_dependency_map(dependency_map)

    expected_internet_subnet_ids = set(
        expected_internet_subnet_ids or []
    )

    resources = dependency_map["resources"]

    route_tables = [
        resource for resource in resources
        if resource.get("type") == "RouteTable"
    ]

    subnets = [
        resource for resource in resources
        if resource.get("type") == "Subnet"
    ]

    findings = []

    # Check route tables for blackhole routes.
    for route_table in route_tables:
        for route in route_table.get("routes", []):
            if route.get("state") == "blackhole":
                destination = route.get("destination", "unknown")
                target = route.get("target", "unknown")

                findings.append(_finding(
                    code="BLACKHOLE_ROUTE",
                    severity="HIGH",
                    resource_id=route_table["id"],
                    resource_type="RouteTable",
                    title="Route table contains a blackhole route",
                    description=(
                        "A configured route is in the blackhole state. "
                        "Traffic matching this route may not reach its "
                        "intended destination."
                    ),
                    evidence={
                        "destination": destination,
                        "target": target,
                        "route_state": "blackhole"
                    },
                    recommendation=(
                        "Inspect the route target and its associated AWS "
                        "resource. Restore a valid target or remove the "
                        "obsolete route after verifying its purpose."
                    )
                ))

    # Check each subnet's effective route table.
    for subnet in subnets:
        subnet_id = subnet["id"]

        # DescribeSubnets reports currently available IPv4 addresses. Zero is
        # direct evidence that a new IPv4 allocation in this subnet cannot be
        # made at scan time; absent counts are unknown and must not alert.
        available_ipv4 = subnet.get("available_ipv4_addresses")
        if available_ipv4 == 0:
            findings.append(_finding(
                code="SUBNET_NO_AVAILABLE_IPV4_ADDRESSES",
                severity="MEDIUM",
                resource_id=subnet_id,
                resource_type="Subnet",
                title="Subnet reports no available IPv4 addresses",
                description=(
                    "AWS reports zero currently available IPv4 addresses in "
                    "this subnet. New IPv4 allocations may fail if a workload "
                    "requires an address; CloudBlast has not established that "
                    "an allocation was attempted or that service impact occurred."
                ),
                evidence={
                    "available_ipv4_addresses": available_ipv4,
                    "subnet_cidr": subnet.get("cidr"),
                    "subnet_state": subnet.get("state")
                },
                recommendation=(
                    "Review subnet address capacity and planned workload "
                    "allocations before deciding whether capacity changes are needed."
                )
            ))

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
                and route_table.get("vpc_id") == subnet.get("vpc_id")
            ]

        if not effective_route_tables:
            findings.append(_finding(
                code="NO_EFFECTIVE_ROUTE_TABLE",
                severity="HIGH",
                resource_id=subnet_id,
                resource_type="Subnet",
                title="Subnet has no discoverable effective route table",
                description=(
                    "No explicitly associated route table or main route "
                    "table was found in the supplied dependency map."
                ),
                evidence={
                    "subnet_id": subnet_id,
                    "associated_route_tables": []
                },
                recommendation=(
                    "Verify route table discovery and subnet associations. "
                    "Associate the subnet with the intended route table "
                    "if the AWS configuration is genuinely missing one."
                )
            ))
            continue

        active_ipv4_internet_route = False
        active_ipv6_internet_route = False

        for route_table in effective_route_tables:
            for route in route_table.get("routes", []):
                if route.get("state") != "active":
                    continue

                destination = route.get("destination")
                target = route.get("target", "")

                if (
                    destination == "0.0.0.0/0"
                    and target.startswith("igw-")
                ):
                    active_ipv4_internet_route = True

                if (
                    destination == "::/0"
                    and target.startswith("igw-")
                ):
                    active_ipv6_internet_route = True

        has_internet_route = (
            active_ipv4_internet_route
            or active_ipv6_internet_route
        )

        if not has_internet_route:
            expected = subnet_id in expected_internet_subnet_ids

            findings.append(_finding(
                code="NO_ACTIVE_INTERNET_DEFAULT_ROUTE",
                severity="MEDIUM" if expected else "INFO",
                resource_id=subnet_id,
                resource_type="Subnet",
                title="No active internet gateway default route found",
                description=(
                    "The subnet's effective route tables do not contain "
                    "an active IPv4 or IPv6 default route to an Internet "
                    "Gateway. This may be intentional for a private subnet."
                ),
                evidence={
                    "evaluated_route_table_ids": [
                        item["id"] for item in effective_route_tables
                    ],
                    "active_ipv4_internet_route": False,
                    "active_ipv6_internet_route": False,
                    "internet_access_expected": expected
                },
                recommendation=(
                    "Confirm whether the subnet is intended to be public. "
                    "If internet access is required, review its route table, "
                    "Internet Gateway attachment and default routes."
                )
            ))

    return findings
