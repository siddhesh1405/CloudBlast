"""Opt-in, read-only collectors for services named in the CloudBlast proposal."""
from datetime import datetime, timedelta, timezone
import json


def _pages(client, operation, key, **kwargs):
    return [item for page in client.get_paginator(operation).paginate(**kwargs)
            for item in page.get(key, [])]


def collect_proposed_services(session, region, collect):
    """Collect EBS, Lambda, and ELBv2 inventory without fetching code or secrets."""
    ec2 = session.client("ec2", region_name=region)
    volumes = collect("DescribeVolumes", "EBSVolume", None,
        lambda: _pages(ec2, "describe_volumes", "Volumes"), [])
    safe_volumes = [{key: value for key, value in item.items() if key in {
        "VolumeId", "Size", "State", "VolumeType", "Encrypted", "KmsKeyId",
        "Iops", "Throughput", "AvailabilityZone", "CreateTime", "Attachments"
    }} for item in volumes]

    lambda_client = session.client("lambda", region_name=region)
    functions = collect("ListFunctions", "LambdaFunction", None,
        lambda: _pages(lambda_client, "list_functions", "Functions"), [])
    safe_functions = []
    for item in functions:
        # Deliberately omit code, environment variables, and other potentially
        # sensitive configuration from the saved report.
        safe = {key: item[key] for key in (
            "FunctionName", "FunctionArn", "Runtime", "Handler", "Role", "State",
            "LastUpdateStatus", "LastModified", "Timeout", "MemorySize", "PackageType",
            "Architectures", "VpcConfig", "TracingConfig"
        ) if key in item}
        safe_functions.append(safe)
    mappings = collect("ListEventSourceMappings", "LambdaEventSourceMapping", None,
        lambda: _pages(lambda_client, "list_event_source_mappings", "EventSourceMappings"), [])
    safe_mappings = [{key: value for key, value in item.items() if key in {
        "UUID", "EventSourceArn", "FunctionArn", "State", "StateTransitionReason",
        "LastModified", "BatchSize", "StartingPosition", "MaximumRetryAttempts"
    }} for item in mappings]

    elbv2 = session.client("elbv2", region_name=region)
    balancers = collect("DescribeLoadBalancers", "LoadBalancer", None,
        lambda: _pages(elbv2, "describe_load_balancers", "LoadBalancers"), [])
    safe_balancers = [{key: item[key] for key in (
        "LoadBalancerArn", "LoadBalancerName", "Type", "Scheme", "State", "VpcId",
        "AvailabilityZones", "DNSName", "IpAddressType", "CreatedTime"
    ) if key in item} for item in balancers]
    target_groups, listeners = [], []
    for balancer in safe_balancers:
        arn = balancer.get("LoadBalancerArn")
        if not arn:
            continue
        groups = collect(f"DescribeTargetGroups:{arn}", "TargetGroup", arn,
            lambda arn=arn: _pages(elbv2, "describe_target_groups", "TargetGroups",
                                   LoadBalancerArn=arn), [])
        for group in groups:
            group_arn = group.get("TargetGroupArn")
            if not group_arn:
                continue
            health = collect(f"DescribeTargetHealth:{group_arn}", "TargetGroup", group_arn,
                lambda group_arn=group_arn: elbv2.describe_target_health(
                    TargetGroupArn=group_arn).get("TargetHealthDescriptions", []), [])
            target_groups.append({key: value for key, value in group.items() if key in {
                "TargetGroupArn", "TargetGroupName", "TargetType", "Protocol", "Port",
                "VpcId", "HealthCheckProtocol", "HealthCheckPort", "HealthCheckPath",
                "Matcher", "LoadBalancerArns", "TargetHealthDescriptions"
            }} | {"TargetHealthDescriptions": health})
        listeners.extend(collect(f"DescribeListeners:{arn}", "LoadBalancer", arn,
            lambda arn=arn: _pages(elbv2, "describe_listeners", "Listeners",
                                   LoadBalancerArn=arn), []))
    safe_listeners = [{key: value for key, value in item.items() if key in {
        "ListenerArn", "LoadBalancerArn", "Port", "Protocol", "SslPolicy", "DefaultActions"
    }} for item in listeners]
    return {"ebs_volumes": safe_volumes, "lambda_functions": safe_functions,
            "lambda_event_source_mappings": safe_mappings, "load_balancers": safe_balancers,
            "load_balancer_target_groups": target_groups,
            "load_balancer_listeners": safe_listeners}


def collect_iam_inventory(session, collect):
    """Read IAM principals, local policies, memberships, and managed attachments.

    This inventories policy relationships; it does not calculate effective
    permissions or retrieve policy documents.
    """
    iam = session.client("iam")
    users = collect("ListUsers", "IAMUser", None,
        lambda: _pages(iam, "list_users", "Users"), [])
    groups = collect("ListGroups", "IAMGroup", None,
        lambda: _pages(iam, "list_groups", "Groups"), [])
    roles = collect("ListRoles", "IAMRole", None,
        lambda: _pages(iam, "list_roles", "Roles"), [])
    policies = collect("ListLocalPolicies", "IAMPolicy", None,
        lambda: _pages(iam, "list_policies", "Policies", Scope="Local"), [])
    memberships, attachments, inline_names = [], [], []
    for user in users:
        name, arn = user.get("UserName"), user.get("Arn")
        if not name or not arn:
            continue
        memberships.extend({"user_arn": arn, "group": group}
            for group in collect(f"ListGroupsForUser:{name}", "IAMUser", arn,
                lambda name=name: _pages(iam, "list_groups_for_user", "Groups", UserName=name), []))
        attachments.extend({"principal_type": "IAMUser", "principal_arn": arn, **item}
            for item in collect(f"ListAttachedUserPolicies:{name}", "IAMUser", arn,
                lambda name=name: _pages(iam, "list_attached_user_policies", "AttachedPolicies", UserName=name), []))
        inline_names.extend({"principal_type": "IAMUser", "principal_arn": arn, "policy_name": policy}
            for policy in collect(f"ListUserPolicies:{name}", "IAMUser", arn,
                lambda name=name: _pages(iam, "list_user_policies", "PolicyNames", UserName=name), []))
    for group in groups:
        name, arn = group.get("GroupName"), group.get("Arn")
        if not name or not arn:
            continue
        attachments.extend({"principal_type": "IAMGroup", "principal_arn": arn, **item}
            for item in collect(f"ListAttachedGroupPolicies:{name}", "IAMGroup", arn,
                lambda name=name: _pages(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=name), []))
        inline_names.extend({"principal_type": "IAMGroup", "principal_arn": arn, "policy_name": policy}
            for policy in collect(f"ListGroupPolicies:{name}", "IAMGroup", arn,
                lambda name=name: _pages(iam, "list_group_policies", "PolicyNames", GroupName=name), []))
    for role in roles:
        name, arn = role.get("RoleName"), role.get("Arn")
        if not name or not arn:
            continue
        attachments.extend({"principal_type": "IAMRole", "principal_arn": arn, **item}
            for item in collect(f"ListAttachedRolePolicies:{name}", "IAMRole", arn,
                lambda name=name: _pages(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name), []))
        inline_names.extend({"principal_type": "IAMRole", "principal_arn": arn, "policy_name": policy}
            for policy in collect(f"ListRolePolicies:{name}", "IAMRole", arn,
                lambda name=name: _pages(iam, "list_role_policies", "PolicyNames", RoleName=name), []))
    return {"iam_users": users, "iam_groups": groups, "iam_roles": roles,
            "iam_policies": policies, "iam_group_memberships": memberships,
            "iam_policy_attachments": attachments, "iam_inline_policy_names": inline_names}


def collect_audit_evidence(session, region, resources, collect, now=None):
    """Read current Config recorder status/history and a bounded CloudTrail window."""
    now = now or datetime.now(timezone.utc)
    config = session.client("config", region_name=region)
    recorder_status = collect("DescribeConfigurationRecorderStatus", "AWSConfig", None,
        lambda: config.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", []), None)
    config_read_succeeded = recorder_status is not None
    if recorder_status is None:
        recorder_status = []
    config_items = []
    active = [item for item in recorder_status if item.get("recording") is True]
    resource_types = {
        "EC2Instance": "AWS::EC2::Instance", "EBSVolume": "AWS::EC2::Volume",
        "LambdaFunction": "AWS::Lambda::Function", "LoadBalancer": "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "S3Bucket": "AWS::S3::Bucket", "VPC": "AWS::EC2::VPC",
        "Subnet": "AWS::EC2::Subnet", "SecurityGroup": "AWS::EC2::SecurityGroup",
    }
    if active:
        for resource in resources:
            resource_type = resource_types.get(resource.get("type"))
            resource_id = resource.get("id")
            if not resource_type or not resource_id:
                continue
            response = collect(f"GetResourceConfigHistory:{resource_type}:{resource_id}",
                "AWSConfigResource", resource_id,
                lambda resource_type=resource_type, resource_id=resource_id:
                    config.get_resource_config_history(ResourceType=resource_type,
                        ResourceId=resource_id, ChronologicalOrder="Reverse", Limit=1)
                    .get("configurationItems", []), [])
            for item in response:
                config_items.append({"resource_type": resource_type, "resource_id": resource_id,
                    "capture_time": item.get("captureTime"), "status": item.get("configurationItemStatus"),
                    "configuration_state_id": item.get("configurationStateId")})
    cloudtrail = session.client("cloudtrail", region_name=region)
    events = collect("LookupEvents", "CloudTrailEvent", None,
        lambda: _pages(cloudtrail, "lookup_events", "Events", StartTime=now-timedelta(hours=24),
                       EndTime=now, MaxResults=50,
                       LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
                       PaginationConfig={"MaxItems": 200}), [])
    safe_events = []
    for event in events:
        safe_event = {key: event[key] for key in
            ("EventId", "EventName", "EventSource", "EventTime", "ReadOnly", "Resources") if key in event}
        try:
            record = json.loads(event.get("CloudTrailEvent", ""))
        except (TypeError, ValueError):
            record = None
        if isinstance(record, dict) and record.get("eventName") == event.get("EventName") and record.get("eventName"):
            response = record.get("responseElements")
            response = response if isinstance(response, dict) else {}
            safe_event["Succeeded"] = not any(
                "errorCode" in item or "errorMessage" in item
                for item in (record, response)
            )
        safe_events.append(safe_event)
    return {"config_recorder_status": recorder_status,
            "config_latest_items": config_items,
            "config_status": "available" if active else ("not_recording" if config_read_succeeded else "unavailable"),
            "cloudtrail_events": safe_events,
            "cloudtrail_window_start": (now-timedelta(hours=24)).isoformat(),
            "cloudtrail_window_end": now.isoformat()}
