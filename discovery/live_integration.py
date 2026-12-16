"""Adapters that turn a read-only AWS inventory into CloudBlast's data model.

The adapter deliberately stores collection failures as data.  A partial
inventory is useful, but consumers must never mistake it for a complete view.
"""
from datetime import datetime, timezone


def _resource(kind, identifier, **fields):
    value = {"type": kind, "id": identifier, **fields}
    return {key: item for key, item in value.items() if item is not None}


def inventory_to_dependency_map(inventory):
    """Normalise Phase 17 AWS output without making any AWS API calls."""
    resources, dependencies = [], []
    seen = set()

    def add(item):
        key = (item["type"], item["id"])
        if key not in seen:
            seen.add(key)
            resources.append(item)
        else:
            next(resource for resource in resources
                 if (resource["type"], resource["id"]) == key).update(item)

    for vpc in inventory.get("vpcs", []):
        add(_resource("VPC", vpc.get("VpcId"), cidr=vpc.get("CidrBlock"), state=vpc.get("State")))
    for subnet in inventory.get("subnets", []):
        subnet_id, vpc_id = subnet.get("SubnetId"), subnet.get("VpcId")
        add(_resource("Subnet", subnet_id, cidr=subnet.get("CidrBlock"), state=subnet.get("State"), vpc_id=vpc_id,
                      available_ipv4_addresses=subnet.get("AvailableIpAddressCount")))
        if subnet_id and vpc_id:
            dependencies.append({"source": subnet_id, "source_type": "Subnet", "target": vpc_id, "target_type": "VPC", "relationship": "belongs_to"})
    for group in inventory.get("security_groups", []):
        group_id, vpc_id = group.get("GroupId"), group.get("VpcId")
        add(_resource("SecurityGroup", group_id, name=group.get("GroupName"), vpc_id=vpc_id,
                      inbound_rules=group.get("IpPermissions", []), outbound_rules=group.get("IpPermissionsEgress", [])))
        if group_id and vpc_id:
            dependencies.append({"source": group_id, "source_type": "SecurityGroup", "target": vpc_id, "target_type": "VPC", "relationship": "belongs_to"})
        # A referenced group in an inbound rule is configuration evidence of
        # an allowed source-group reference, not proof of network reachability.
        for permission in group.get("IpPermissions", []):
            if not isinstance(permission, dict):
                continue
            for peer in permission.get("UserIdGroupPairs", []):
                peer_id = peer.get("GroupId") if isinstance(peer, dict) else None
                if not (group_id and peer_id):
                    continue
                dependencies.append({"source": group_id, "source_type": "SecurityGroup",
                    "target": peer_id, "target_type": "SecurityGroup",
                    "relationship": "ingress_rule_references",
                    "evidence_source": "DescribeSecurityGroups.IpPermissions.UserIdGroupPairs",
                    "confidence": "observed_configuration",
                    "evidence": {"rule_direction": "ingress",
                        "ip_protocol": permission.get("IpProtocol"),
                        "from_port": permission.get("FromPort"),
                        "to_port": permission.get("ToPort"),
                        "referenced_group_id": peer_id,
                        "referenced_user_id": peer.get("UserId"),
                        "referenced_vpc_id": peer.get("VpcId"),
                        "description": peer.get("Description")}})
    for route_table in inventory.get("route_tables", []):
        table_id, vpc_id = route_table.get("RouteTableId"), route_table.get("VpcId")
        associations = route_table.get("Associations", [])
        add(_resource("RouteTable", table_id, vpc_id=vpc_id,
                      is_main=any(item.get("Main", False) for item in associations),
                      associations=[item.get("SubnetId") for item in associations if item.get("SubnetId")],
                      routes=[{
                          "destination": (route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock") or route.get("DestinationPrefixListId")),
                          "target": next((route.get(key) for key in ("GatewayId", "NatGatewayId", "TransitGatewayId", "NetworkInterfaceId", "VpcPeeringConnectionId", "InstanceId", "EgressOnlyInternetGatewayId", "LocalGatewayId") if route.get(key)), "unknown"),
                          "state": route.get("State")
                      } for route in route_table.get("Routes", []) if isinstance(route, dict)]))
        if table_id and vpc_id:
            dependencies.append({"source": table_id, "source_type": "RouteTable", "target": vpc_id, "target_type": "VPC", "relationship": "belongs_to"})
        for association in route_table.get("Associations", []):
            subnet_id = association.get("SubnetId")
            if table_id and subnet_id:
                dependencies.append({"source": table_id, "source_type": "RouteTable", "target": subnet_id, "target_type": "Subnet", "relationship": "associated_with"})
        target_types = {
            "NatGatewayId": "NATGateway",
            "TransitGatewayId": "TransitGateway", "NetworkInterfaceId": "NetworkInterface",
            "VpcPeeringConnectionId": "VPCPeeringConnection", "InstanceId": "EC2Instance",
            "EgressOnlyInternetGatewayId": "EgressOnlyInternetGateway", "LocalGatewayId": "LocalGateway",
        }
        for route in route_table.get("Routes", []):
            if not isinstance(route, dict):
                continue
            target_field = next((field for field in (*target_types, "GatewayId") if route.get(field)), None)
            target_id = route.get(target_field) if target_field else None
            target_type = target_types.get(target_field)
            if target_field == "GatewayId":
                gateway_prefixes = {"igw-": "InternetGateway", "vgw-": "VirtualPrivateGateway",
                                    "vpce-": "VpcEndpoint"}
                target_type = next((kind for prefix, kind in gateway_prefixes.items()
                                    if str(target_id).startswith(prefix)), None)
            if not (table_id and target_id and target_type):
                continue
            add(_resource(target_type, target_id, route_target=True))
            dependencies.append({"source": table_id, "source_type": "RouteTable",
                "target": target_id, "target_type": target_type, "relationship": "routes_to",
                "destination": (route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
                                or route.get("DestinationPrefixListId")),
                "route_state": route.get("State")})
    explicitly_associated = {
        association.get("SubnetId")
        for route_table in inventory.get("route_tables", [])
        for association in route_table.get("Associations", [])
        if association.get("SubnetId")
    }
    for route_table in inventory.get("route_tables", []):
        if not any(item.get("Main", False) for item in route_table.get("Associations", [])):
            continue
        table_id, vpc_id = route_table.get("RouteTableId"), route_table.get("VpcId")
        for subnet in inventory.get("subnets", []):
            subnet_id = subnet.get("SubnetId")
            if (table_id and subnet_id and subnet.get("VpcId") == vpc_id
                    and subnet_id not in explicitly_associated):
                dependencies.append({"source": table_id, "source_type": "RouteTable",
                    "target": subnet_id, "target_type": "Subnet", "relationship": "effective_for"})
    for interface in inventory.get("network_interfaces", []):
        interface_id, subnet_id = interface.get("NetworkInterfaceId"), interface.get("SubnetId")
        add(_resource("NetworkInterface", interface_id, subnet_id=subnet_id, status=interface.get("Status")))
        if interface_id and subnet_id:
            dependencies.append({"source": interface_id, "source_type": "NetworkInterface", "target": subnet_id, "target_type": "Subnet", "relationship": "attached_to"})
        for group in interface.get("Groups", []):
            if interface_id and group.get("GroupId"):
                dependencies.append({"source": interface_id, "source_type": "NetworkInterface", "target": group["GroupId"], "target_type": "SecurityGroup", "relationship": "protected_by"})
    for instance in inventory.get("ec2_instances", []):
        instance_id, subnet_id = instance.get("InstanceId"), instance.get("SubnetId")
        checks = instance.get("CloudBlastStatusChecks", {})
        profile_data = instance.get("IamInstanceProfile")
        profile_arn = profile_data.get("Arn") if isinstance(profile_data, dict) else None
        add(_resource("EC2Instance", instance_id, state=(instance.get("State") or {}).get("Name"), subnet_id=subnet_id,
                      system_status=checks.get("system_status"), instance_status=checks.get("instance_status"),
                      system_status_details=checks.get("system_details"), instance_status_details=checks.get("instance_details"),
                      security_group_ids=[item.get("GroupId") for item in instance.get("SecurityGroups", [])]))
        if instance_id and subnet_id:
            dependencies.append({"source": instance_id, "source_type": "EC2Instance", "target": subnet_id, "target_type": "Subnet", "relationship": "runs_in"})
        for group in instance.get("SecurityGroups", []):
            if instance_id and group.get("GroupId"):
                dependencies.append({"source": instance_id, "source_type": "EC2Instance", "target": group["GroupId"], "target_type": "SecurityGroup", "relationship": "protected_by"})
        if instance_id and profile_arn:
            add(_resource("IAMInstanceProfile", profile_arn, arn=profile_arn))
            dependencies.append({"source": instance_id, "source_type": "EC2Instance",
                "target": profile_arn, "target_type": "IAMInstanceProfile",
                "relationship": "has_instance_profile"})
    for profile in inventory.get("iam_instance_profiles", []):
        if not isinstance(profile, dict):
            continue
        profile_arn = profile.get("Arn")
        if not profile_arn:
            continue
        add(_resource("IAMInstanceProfile", profile_arn, arn=profile_arn,
                      profile_name=profile.get("InstanceProfileName")))
        roles = profile.get("Roles", [])
        for role in roles if isinstance(roles, list) else []:
            if not isinstance(role, dict):
                continue
            role_arn, role_name = role.get("Arn"), role.get("RoleName")
            if not role_arn:
                continue
            add(_resource("IAMRole", role_arn, arn=role_arn, role_name=role_name,
                          evidence_scope="instance_profile_membership_only"))
            dependencies.append({"source": profile_arn, "source_type": "IAMInstanceProfile",
                "target": role_arn, "target_type": "IAMRole", "relationship": "includes_role"})
    known_instance_ids = {item.get("InstanceId") for item in inventory.get("ec2_instances", [])}
    for volume in inventory.get("ebs_volumes", []):
        volume_id = volume.get("VolumeId")
        add(_resource("EBSVolume", volume_id, size_gib=volume.get("Size"), state=volume.get("State"),
            volume_type=volume.get("VolumeType"), encrypted=volume.get("Encrypted"),
            kms_key_id=volume.get("KmsKeyId"), iops=volume.get("Iops"),
            availability_zone=volume.get("AvailabilityZone"), throughput=volume.get("Throughput")))
        for attachment in volume.get("Attachments", []):
            instance_id = attachment.get("InstanceId") if isinstance(attachment, dict) else None
            if volume_id and instance_id and instance_id in known_instance_ids:
                dependencies.append({"source": instance_id, "source_type": "EC2Instance",
                    "target": volume_id, "target_type": "EBSVolume", "relationship": "uses",
                    "evidence": {"attachment_state": attachment.get("State"),
                                 "device": attachment.get("Device")},
                    "evidence_source": "DescribeVolumes.Attachments", "confidence": "observed_configuration"})
    lambda_arns = {item.get("FunctionArn") for item in inventory.get("lambda_functions", [])
                   if item.get("FunctionArn")}
    for function in inventory.get("lambda_functions", []):
        function_arn = function.get("FunctionArn")
        function_name = function.get("FunctionName")
        vpc = function.get("VpcConfig") or {}
        add(_resource("LambdaFunction", function_arn, name=function_name, runtime=function.get("Runtime"),
            handler=function.get("Handler"), state=function.get("State"),
            last_update_status=function.get("LastUpdateStatus"), timeout_seconds=function.get("Timeout"),
            memory_mb=function.get("MemorySize"), subnet_ids=vpc.get("SubnetIds", []),
            security_group_ids=vpc.get("SecurityGroupIds", []), evidence_scope="function_configuration"))
        role_arn = function.get("Role")
        if function_arn and role_arn:
            add(_resource("IAMRole", role_arn, arn=role_arn, evidence_scope="function_execution_role_reference"))
            dependencies.append({"source": function_arn, "source_type": "LambdaFunction",
                "target": role_arn, "target_type": "IAMRole", "relationship": "assumes_role",
                "evidence_source": "Lambda.GetFunctionConfiguration.Role",
                "confidence": "observed_configuration"})
        for subnet_id in vpc.get("SubnetIds", []):
            if function_arn and subnet_id:
                dependencies.append({"source": function_arn, "source_type": "LambdaFunction",
                    "target": subnet_id, "target_type": "Subnet", "relationship": "runs_in",
                    "evidence_source": "Lambda.GetFunctionConfiguration.VpcConfig",
                    "confidence": "observed_configuration"})
        for group_id in vpc.get("SecurityGroupIds", []):
            if function_arn and group_id:
                dependencies.append({"source": function_arn, "source_type": "LambdaFunction",
                    "target": group_id, "target_type": "SecurityGroup", "relationship": "protected_by",
                    "evidence_source": "Lambda.GetFunctionConfiguration.VpcConfig",
                    "confidence": "observed_configuration"})
    for mapping in inventory.get("lambda_event_source_mappings", []):
        source_arn, function_arn = mapping.get("EventSourceArn"), mapping.get("FunctionArn")
        if source_arn and function_arn and function_arn in lambda_arns:
            add(_resource("ExternalEventSource", source_arn, discovered=False,
                          evidence_scope="lambda_event_source_mapping"))
            dependencies.append({"source": source_arn, "source_type": "ExternalEventSource",
                "target": function_arn, "target_type": "LambdaFunction", "relationship": "triggers",
                "evidence": {"mapping_state": mapping.get("State"), "mapping_uuid": mapping.get("UUID")},
                "evidence_source": "Lambda.ListEventSourceMappings",
                "confidence": "observed_configuration"})
    target_group_arns = set()
    for balancer in inventory.get("load_balancers", []):
        lb_arn = balancer.get("LoadBalancerArn")
        add(_resource("LoadBalancer", lb_arn, name=balancer.get("LoadBalancerName"),
            load_balancer_type=balancer.get("Type"), scheme=balancer.get("Scheme"),
            state=(balancer.get("State") or {}).get("Code"), vpc_id=balancer.get("VpcId"),
            dns_name=balancer.get("DNSName"), evidence_scope="load_balancer_configuration"))
    for group in inventory.get("load_balancer_target_groups", []):
        group_arn = group.get("TargetGroupArn")
        if not group_arn:
            continue
        target_group_arns.add(group_arn)
        health_records = group.get("TargetHealthDescriptions")
        health_status = inventory.get("operation_status", {}).get(f"DescribeTargetHealth:{group_arn}")
        health_available = isinstance(health_records, list) and health_status != "failed"
        unhealthy_targets = []
        for item in health_records or []:
            target_health = item.get("TargetHealth", {}) if isinstance(item, dict) else {}
            if target_health.get("State") == "unhealthy":
                target = item.get("Target", {})
                unhealthy_targets.append({"target_id": target.get("Id"),
                    "target_port": target.get("Port"), "reason": target_health.get("Reason"),
                    "description": target_health.get("Description")})
        add(_resource("TargetGroup", group_arn, name=group.get("TargetGroupName"),
            target_type=group.get("TargetType"), protocol=group.get("Protocol"), port=group.get("Port"),
            vpc_id=group.get("VpcId"), health_check_path=group.get("HealthCheckPath"),
            health_observation_status="available" if health_available else "unavailable",
            unhealthy_targets=unhealthy_targets))
        for lb_arn in group.get("LoadBalancerArns", []):
            if lb_arn:
                dependencies.append({"source": lb_arn, "source_type": "LoadBalancer",
                    "target": group_arn, "target_type": "TargetGroup", "relationship": "forwards_to",
                    "evidence_source": "ELBv2.DescribeTargetGroups.LoadBalancerArns",
                    "confidence": "observed_configuration"})
        for target in group.get("TargetHealthDescriptions", []):
            target_info = target.get("Target", {})
            target_id = target_info.get("Id")
            target_type = group.get("TargetType")
            if not target_id:
                continue
            resource_type = {"instance": "EC2Instance", "lambda": "LambdaFunction"}.get(target_type)
            if resource_type == "EC2Instance" and target_id not in known_instance_ids:
                continue
            if resource_type == "LambdaFunction" and target_id not in lambda_arns:
                continue
            if not resource_type:
                resource_type = "ExternalTarget"
                add(_resource(resource_type, target_id, discovered=False,
                    target_type=target_type, evidence_scope="load_balancer_registration"))
            health = target.get("TargetHealth", {})
            dependencies.append({"source": group_arn, "source_type": "TargetGroup",
                "target": target_id, "target_type": resource_type, "relationship": "registers_target",
                "evidence": {"health_state": health.get("State"), "health_reason": health.get("Reason"),
                             "port": target_info.get("Port"), "availability_zone": target_info.get("AvailabilityZone")},
                "evidence_source": "ELBv2.DescribeTargetHealth", "confidence": "observed_configuration"})
    for listener in inventory.get("load_balancer_listeners", []):
        listener_arn, lb_arn = listener.get("ListenerArn"), listener.get("LoadBalancerArn")
        add(_resource("LoadBalancerListener", listener_arn, protocol=listener.get("Protocol"),
            port=listener.get("Port"), evidence_scope="listener_configuration"))
        if listener_arn and lb_arn:
            dependencies.append({"source": lb_arn, "source_type": "LoadBalancer",
                "target": listener_arn, "target_type": "LoadBalancerListener", "relationship": "has_listener",
                "evidence_source": "ELBv2.DescribeListeners", "confidence": "observed_configuration"})
        for action in listener.get("DefaultActions", []):
            group_arn = action.get("TargetGroupArn")
            if listener_arn and group_arn in target_group_arns:
                dependencies.append({"source": listener_arn, "source_type": "LoadBalancerListener",
                    "target": group_arn, "target_type": "TargetGroup", "relationship": "forwards_to",
                    "evidence_source": "ELBv2.DescribeListeners.DefaultActions",
                    "confidence": "observed_configuration"})
    for user in inventory.get("iam_users", []):
        arn = user.get("Arn")
        add(_resource("IAMUser", arn, name=user.get("UserName"), path=user.get("Path"),
                      evidence_scope="identity_inventory"))
    for group in inventory.get("iam_groups", []):
        arn = group.get("Arn")
        add(_resource("IAMGroup", arn, name=group.get("GroupName"), path=group.get("Path"),
                      evidence_scope="identity_inventory"))
    for role in inventory.get("iam_roles", []):
        arn = role.get("Arn")
        add(_resource("IAMRole", arn, name=role.get("RoleName"), path=role.get("Path"),
                      evidence_scope="identity_inventory"))
    for policy in inventory.get("iam_policies", []):
        arn = policy.get("Arn")
        add(_resource("IAMPolicy", arn, name=policy.get("PolicyName"), path=policy.get("Path"),
            attachment_count=policy.get("AttachmentCount"), evidence_scope="managed_policy_metadata"))
    for membership in inventory.get("iam_group_memberships", []):
        user, group = membership.get("user_arn"), membership.get("group", {})
        group_arn = group.get("Arn") if isinstance(group, dict) else None
        if user and group_arn:
            dependencies.append({"source": user, "source_type": "IAMUser", "target": group_arn,
                "target_type": "IAMGroup", "relationship": "belongs_to",
                "evidence_source": "IAM.ListGroupsForUser", "confidence": "observed_configuration"})
    for attachment in inventory.get("iam_policy_attachments", []):
        principal_arn, policy_arn = attachment.get("principal_arn"), attachment.get("PolicyArn")
        if not (principal_arn and policy_arn):
            continue
        principal_type = attachment.get("principal_type")
        add(_resource("IAMPolicy", policy_arn, name=attachment.get("PolicyName"),
                      evidence_scope="attached_managed_policy_metadata"))
        dependencies.append({"source": principal_arn, "source_type": principal_type,
            "target": policy_arn, "target_type": "IAMPolicy", "relationship": "policy_attached",
            "evidence_source": "IAM.ListAttached*Policies", "confidence": "observed_configuration"})
    for inline in inventory.get("iam_inline_policy_names", []):
        principal_arn, name = inline.get("principal_arn"), inline.get("policy_name")
        if not (principal_arn and name):
            continue
        principal_type = inline.get("principal_type")
        policy_id = f"{principal_arn}::inline::{name}"
        add(_resource("IAMInlinePolicy", policy_id, name=name, document_collected=False,
                      evidence_scope="inline_policy_name_only"))
        dependencies.append({"source": principal_arn, "source_type": principal_type,
            "target": policy_id, "target_type": "IAMInlinePolicy", "relationship": "inline_policy_named",
            "evidence_source": "IAM.List*Policies", "confidence": "observed_configuration"})
    for bucket in inventory.get("s3_buckets", []):
        add(_resource("S3Bucket", bucket.get("Name"), creation_date=str(bucket.get("CreationDate")) if bucket.get("CreationDate") else None,
                      region=bucket.get("bucket_region"), bucket_region_status=bucket.get("bucket_region_status"),
                      versioning=bucket.get("versioning"),
                      policy_status=bucket.get("policy_status"), acl=bucket.get("acl"),
                      public_access_block=bucket.get("public_access_block"), encryption=bucket.get("encryption"),
                      request_metrics_configurations=bucket.get("request_metrics_configurations"),
                      request_metrics_collection_status=bucket.get("request_metrics_collection_status"),
                      lambda_notifications=bucket.get("lambda_notifications", [])))
        bucket_id = bucket.get("Name")
        for notification in bucket.get("lambda_notifications", []):
            if not isinstance(notification, dict):
                continue
            function_arn = notification.get("lambda_arn")
            if not (bucket_id and function_arn):
                continue
            if not any(resource.get("type") == "LambdaFunction" and resource.get("id") == function_arn
                       for resource in resources):
                add(_resource("LambdaFunction", function_arn, discovered=False,
                              evidence_scope="s3_notification_configuration"))
            dependencies.append({"source": bucket_id, "source_type": "S3Bucket",
                "target": function_arn, "target_type": "LambdaFunction", "relationship": "triggers",
                "evidence": {key: notification.get(key) for key in ("id", "events", "filter")
                             if notification.get(key) is not None},
                "evidence_source": "S3.GetBucketNotificationConfiguration.LambdaFunctionConfigurations",
                "confidence": "observed_configuration"})
    # Keep relationship provenance with the graph edges. `effective_for` is a
    # derived main-route-table relationship; other listed edges come directly
    # from AWS inventory relationships/configuration.
    edge_sources = {
        "belongs_to": "DescribeSubnets_or_DescribeSecurityGroups",
        "associated_with": "DescribeRouteTables",
        "effective_for": "derived_from_DescribeRouteTables_Main_association",
        "routes_to": "DescribeRouteTables",
        "attached_to": "DescribeNetworkInterfaces",
        "protected_by": "DescribeNetworkInterfaces_or_DescribeInstances",
        "runs_in": "DescribeInstances",
        "has_instance_profile": "DescribeInstances.IamInstanceProfile",
        "includes_role": "IAM.GetInstanceProfile.Roles",
        "ingress_rule_references": "DescribeSecurityGroups.IpPermissions.UserIdGroupPairs",
    }
    # Keep one typed group-reference relationship while retaining every rule
    # that supports it; graph-level deduplication must not discard evidence.
    collapsed, references = [], {}
    for edge in dependencies:
        if edge.get("relationship") != "ingress_rule_references":
            collapsed.append(edge)
            continue
        key = (edge.get("source_type"), edge.get("source"), edge.get("target_type"), edge.get("target"))
        if key not in references:
            merged = dict(edge)
            merged["evidence"] = {"rule_direction": "ingress", "referenced_group_id": edge["target"],
                                  "rules": [dict(edge.get("evidence", {}))]}
            references[key] = merged
            collapsed.append(merged)
        else:
            references[key]["evidence"]["rules"].append(dict(edge.get("evidence", {})))
    dependencies = collapsed
    for edge in dependencies:
        edge["evidence_source"] = edge.get("evidence_source") or edge_sources.get(edge.get("relationship"), "normalized_inventory")
        edge["confidence"] = edge.get("confidence") or ("derived" if edge.get("relationship") == "effective_for" else "observed_configuration")
        edge["evidence"] = edge.get("evidence") or {
            "source_resource_id": edge.get("source"),
            "target_resource_id": edge.get("target"),
            "relationship": edge.get("relationship"),
            **({"destination": edge["destination"]} if edge.get("destination") else {}),
            **({"route_state": edge["route_state"]} if edge.get("route_state") else {}),
        }
    resources = [item for item in resources if item["id"]]
    return {
        "schema_version": 1, "source": "aws_read_only_inventory", "read_only": True,
        "generated_at": datetime.now(timezone.utc).isoformat(), "region": inventory.get("region"),
        "collection_status": inventory.get("collection_status", "incomplete" if inventory.get("collection_errors") else "complete"),
        "operation_status": inventory.get("operation_status", {}),
        "collection_errors": inventory.get("collection_errors", []), "resources": resources, "dependencies": dependencies,
    }


def merge_dependency_maps(existing, discovered):
    """Return a non-mutating merge, preferring live values for matching IDs."""
    combined = {(r.get("type"), r.get("id")): dict(r) for r in existing.get("resources", [])}
    combined.update({(r.get("type"), r.get("id")): dict(r) for r in discovered.get("resources", [])})
    edges = existing.get("dependencies", []) + discovered.get("dependencies", [])
    unique_edges, seen_edges = [], set()
    for edge in edges:
        key = (edge.get("source_type"), edge.get("source"), edge.get("target_type"), edge.get("target"), edge.get("relationship"))
        if key not in seen_edges:
            seen_edges.add(key); unique_edges.append(edge)
    return {"resources": list(combined.values()), "dependencies": unique_edges}
