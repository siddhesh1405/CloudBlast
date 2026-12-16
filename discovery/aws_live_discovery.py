"""Read-only, partial-failure tolerant AWS inventory for CloudBlast."""
import os
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError

DEFAULT_REGION = "eu-north-1"


def create_session(region: Optional[str] = None, profile: Optional[str] = None):
    selected_region = region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or DEFAULT_REGION
    selected_profile = profile or os.getenv("AWS_PROFILE") or os.getenv("AWS_DEFAULT_PROFILE")
    kwargs = {"region_name": selected_region}
    if selected_profile:
        kwargs["profile_name"] = selected_profile
    return boto3.Session(**kwargs)


def _all_pages(client, operation: str, result_key: str, **kwargs) -> List[Dict[str, Any]]:
    # S3 ListBuckets is paginated by continuation token but is not exposed as a
    # Boto3 paginator in every supported botocore version.
    if operation == "list_buckets":
        items, token = [], None
        while True:
            request = {**kwargs}
            if token:
                request["ContinuationToken"] = token
            page = client.list_buckets(**request)
            items.extend(page.get(result_key, []))
            if not page.get("IsTruncated"):
                return items
            token = page.get("NextContinuationToken") or page.get("ContinuationToken")
            if not token:
                raise ValueError("Truncated S3 bucket listing omitted continuation token")
    return [item for page in client.get_paginator(operation).paginate(**kwargs)
            for item in page.get(result_key, [])]


def safe_error_message(error: Exception) -> str:
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "AWSClientError")
        return f"AWS request failed ({code}); check read-only IAM permissions and region."
    if isinstance(error, BotoCoreError):
        return "AWS connection or credential resolution failed; check local AWS CLI/profile configuration."
    return f"AWS collection failed ({type(error).__name__}); check configuration and read-only permissions."


def _error(resource_type, resource_id, operation, error):
    return {"resource_type": resource_type, "resource_id": resource_id,
            "operation": operation, "status": "unavailable", "reason": safe_error_message(error)}


def _scope_state(selected, statuses, errors, operation_prefixes):
    if not selected:
        return {"status": "not_requested", "selected": False}
    matching = {name: state for name, state in statuses.items()
                if any(name == prefix or name.startswith(prefix + ":") for prefix in operation_prefixes)}
    matching_errors = [item for item in errors if any(
        str(item.get("operation", "")) == prefix or
        str(item.get("operation", "")).startswith(prefix + ":")
        for prefix in operation_prefixes)]
    bad = {"failed", "partial", "unavailable", "not_attempted_due_to_parent_failure"}
    failed = bool(matching_errors or any(value in bad for value in matching.values()))
    return {"status": "incomplete" if failed else "complete", "selected": True,
            "operations_checked": sorted(matching), "error_count": len(matching_errors)}


def build_scope_coverage(regions, account_operation_status=None, account_errors=None,
                         include_research_extensions=True, include_iam_instance_profiles=False,
                         include_iam_inventory=False, include_audit_evidence=False,
                         include_s3_request_metrics=False):
    """Summarize selected service scope separately from each operation's result."""
    status_values = {}
    for name, value in (account_operation_status or {}).items():
        status_values.setdefault(name, set()).add(value)
    errors = list(account_errors or [])
    for region in regions:
        inventory = region.get("inventory", region)
        for name, value in inventory.get("operation_status", {}).items():
            status_values.setdefault(name, set()).add(value)
        errors.extend(inventory.get("collection_errors", []))
    # A success in one region must not hide a denial in another region.
    statuses = {name: ("failed" if any(value in {"failed", "partial", "unavailable",
                   "not_attempted_due_to_parent_failure"} for value in values)
                       else sorted(values)[0]) for name, values in status_values.items()}
    groups = {
        "core_inventory": _scope_state(True, statuses, errors, [
            "RegionScan", "GetCallerIdentity", "DescribeVpcs", "DescribeSubnets", "DescribeRouteTables",
            "DescribeSecurityGroups", "DescribeSecurityGroupRules", "DescribeNetworkInterfaces",
            "DescribeInstances", "DescribeInstanceStatus", "ListBuckets", "GetBucketLocation",
            "GetBucketVersioning", "GetBucketPolicyStatus", "GetBucketAcl",
            "GetPublicAccessBlock", "GetBucketEncryption"]),
        "service_extensions": _scope_state(include_research_extensions, statuses, errors, [
            "RegionScan", "DescribeVolumes", "ListFunctions", "ListEventSourceMappings", "DescribeLoadBalancers",
            "DescribeTargetGroups", "DescribeTargetHealth", "DescribeListeners",
            "GetBucketNotificationConfiguration"]),
        "iam_instance_profiles": _scope_state(include_iam_instance_profiles, statuses, errors,
            ["GetInstanceProfile"]),
        "iam_inventory": _scope_state(include_iam_inventory, statuses, errors, [
            "ListUsers", "ListGroups", "ListRoles", "ListPolicies", "ListGroupsForUser",
            "ListAttached", "ListUserPolicies", "ListGroupPolicies", "ListRolePolicies"]),
        "audit_evidence": _scope_state(include_audit_evidence, statuses, errors, [
            "DescribeConfigurationRecorderStatus", "GetResourceConfigHistory", "LookupEvents"]),
        "cloudwatch_metrics": _scope_state(True, statuses, errors, ["GetMetricStatistics"]),
        "s3_request_metrics": _scope_state(include_s3_request_metrics, statuses, errors,
            ["ListBucketMetricsConfigurations"]),
    }
    return groups


def collect_inventory(session, vpc_ids: Optional[List[str]] = None,
                      include_iam_instance_profiles: bool = False,
                      include_s3_request_metrics: bool = False,
                      include_research_extensions: bool = True,
                      include_iam_inventory: bool = False,
                      include_audit_evidence: bool = False,
                      include_s3_inventory: bool = True) -> Dict[str, Any]:
    """Collect supported inventory; retain empty-success and failure separately."""
    region = session.region_name or DEFAULT_REGION
    errors, operation_status = [], {}

    def collect(label, resource_type, resource_id, callback, default):
        try:
            value = callback()
            operation_status[label] = "succeeded"
            return value
        except Exception as exc:
            operation_status[label] = "failed"
            errors.append(_error(resource_type, resource_id, label, exc))
            return default

    sts = session.client("sts")
    identity = collect("GetCallerIdentity", "Account", None, sts.get_caller_identity, {})
    ec2 = session.client("ec2", region_name=region)
    vpc_kwargs = {"VpcIds": vpc_ids} if vpc_ids else {}
    vpcs = collect("DescribeVpcs", "VPC", None,
                   lambda: _all_pages(ec2, "describe_vpcs", "Vpcs", **vpc_kwargs), [])
    discovered_ids = [vpc.get("VpcId") for vpc in vpcs if vpc.get("VpcId")]

    def by_vpc(operation, key, label):
        # A successful empty VPC result means these collections are empty, not failed.
        if not discovered_ids:
            operation_status[label] = ("not_attempted_due_to_parent_failure"
                                       if operation_status.get("DescribeVpcs") == "failed"
                                       else "succeeded_empty_scope")
            return []
        return collect(label, "AWSResource", None,
                       lambda: _all_pages(ec2, operation, key,
                           Filters=[{"Name": "vpc-id", "Values": discovered_ids}]), [])

    subnets = by_vpc("describe_subnets", "Subnets", "DescribeSubnets")
    route_tables = by_vpc("describe_route_tables", "RouteTables", "DescribeRouteTables")
    security_groups = by_vpc("describe_security_groups", "SecurityGroups", "DescribeSecurityGroups")
    group_ids = [group.get("GroupId") for group in security_groups if group.get("GroupId")]
    security_group_rules = collect("DescribeSecurityGroupRules", "SecurityGroupRule", None,
        lambda: _all_pages(ec2, "describe_security_group_rules", "SecurityGroupRules",
            Filters=[{"Name": "group-id", "Values": group_ids}]), []) if group_ids else []
    if not group_ids:
        operation_status["DescribeSecurityGroupRules"] = (
            "not_attempted_due_to_parent_failure"
            if operation_status.get("DescribeSecurityGroups") == "failed"
            else "succeeded_empty_scope")
    interfaces = by_vpc("describe_network_interfaces", "NetworkInterfaces", "DescribeNetworkInterfaces")
    reservations = collect("DescribeInstances", "EC2Instance", None,
        lambda: _all_pages(ec2, "describe_instances", "Reservations"), [])
    instances = [instance for reservation in reservations for instance in reservation.get("Instances", [])]
    iam_instance_profiles = []
    profile_arns = sorted({(instance.get("IamInstanceProfile") or {}).get("Arn") for instance in instances
                           if (instance.get("IamInstanceProfile") or {}).get("Arn")})
    if include_iam_instance_profiles and profile_arns:
        iam = session.client("iam")
        for profile_arn in profile_arns:
            profile_name = profile_arn.rsplit("/", 1)[-1]
            profile = collect(f"GetInstanceProfile:{profile_name}", "IAMInstanceProfile", profile_arn,
                lambda profile_name=profile_name: iam.get_instance_profile(InstanceProfileName=profile_name).get("InstanceProfile", {}), {})
            if profile:
                iam_instance_profiles.append(profile)
    elif include_iam_instance_profiles:
        operation_status["GetInstanceProfile"] = ("not_attempted_due_to_parent_failure"
            if operation_status.get("DescribeInstances") == "failed" else "succeeded_empty_scope")
    instance_ids = [instance.get("InstanceId") for instance in instances if instance.get("InstanceId")]
    statuses = collect("DescribeInstanceStatus", "EC2Instance", None,
        lambda: _all_pages(ec2, "describe_instance_status", "InstanceStatuses",
                           IncludeAllInstances=True), []) if instances else []
    if not instances:
        operation_status["DescribeInstanceStatus"] = (
            "not_attempted_due_to_parent_failure"
            if operation_status.get("DescribeInstances") == "failed"
            else "succeeded_empty_scope")
    status_by_id = {item.get("InstanceId"): item for item in statuses}
    for instance in instances:
        status = status_by_id.get(instance.get("InstanceId"), {})
        instance["CloudBlastStatusChecks"] = {
            "system_status": status.get("SystemStatus", {}).get("Status", "not_available"),
            "instance_status": status.get("InstanceStatus", {}).get("Status", "not_available"),
            "system_details": status.get("SystemStatus", {}).get("Details", []),
            "instance_details": status.get("InstanceStatus", {}).get("Details", []),
        }

    s3 = session.client("s3")
    buckets = (collect("ListBuckets", "S3Bucket", None,
        lambda: _all_pages(s3, "list_buckets", "Buckets"), []) if include_s3_inventory else [])
    if not include_s3_inventory:
        operation_status["ListBuckets"] = "account_level_collection_in_other_region_record"
    bucket_details = ("GetBucketVersioning", "GetBucketPolicyStatus", "GetBucketAcl",
                      "GetPublicAccessBlock", "GetBucketEncryption", "GetBucketLocation")
    for bucket in buckets:
        name = bucket.get("Name")
        if not name:
            continue
        for label in bucket_details:
            operation_status.setdefault(label, "succeeded")
        def bucket_read(label, method, missing_code=None, client=None):
            try:
                return getattr(client or s3, method)(Bucket=name)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if missing_code and code in missing_code:
                    return None
                errors.append(_error("S3Bucket", name, label, exc))
                operation_status[label] = "partial"
                return "__unavailable__"
            except Exception as exc:
                errors.append(_error("S3Bucket", name, label, exc))
                operation_status[label] = "partial"
                return "__unavailable__"

        value = bucket_read("GetBucketLocation", "get_bucket_location", client=s3)
        if value == "__unavailable__":
            bucket["bucket_region_status"] = "unavailable"
            bucket_s3 = s3
        else:
            location = (value or {}).get("LocationConstraint")
            bucket["bucket_region"] = "eu-west-1" if location == "EU" else (location or "us-east-1")
            bucket["bucket_region_status"] = "available"
            bucket_s3 = session.client("s3", region_name=bucket["bucket_region"])

        value = bucket_read("GetBucketVersioning", "get_bucket_versioning", client=bucket_s3)
        if value != "__unavailable__":
            bucket["versioning"] = {"status": value.get("Status", "Disabled"),
                                    "mfa_delete": value.get("MFADelete", "Disabled")}
        value = bucket_read("GetBucketPolicyStatus", "get_bucket_policy_status", {"NoSuchBucketPolicy", "NoSuchPolicy"}, client=bucket_s3)
        if value == "__unavailable__": bucket["policy_status"] = {"status": "unavailable"}
        elif value is not None: bucket["policy_status"] = value.get("PolicyStatus", {})
        value = bucket_read("GetBucketAcl", "get_bucket_acl", client=bucket_s3)
        if value != "__unavailable__": bucket["acl"] = value.get("Grants", []) if value else None
        value = bucket_read("GetPublicAccessBlock", "get_public_access_block", {"NoSuchPublicAccessBlockConfiguration"}, client=bucket_s3)
        if value == "__unavailable__": bucket["public_access_block"] = {"status": "unavailable"}
        elif value is None: bucket["public_access_block"] = {"status": "missing"}
        else: bucket["public_access_block"] = value.get("PublicAccessBlockConfiguration", {})
        value = bucket_read("GetBucketEncryption", "get_bucket_encryption", {"ServerSideEncryptionConfigurationNotFoundError"}, client=bucket_s3)
        if value == "__unavailable__": bucket["encryption"] = {"status": "unavailable"}
        elif value is None: bucket["encryption"] = {"status": "missing"}
        else: bucket["encryption"] = value.get("ServerSideEncryptionConfiguration", {})
        if include_s3_request_metrics:
            try:
                if bucket.get("bucket_region_status") != "available":
                    raise RuntimeError("Bucket region unavailable; cannot safely read its metrics configuration")
                regional_s3 = session.client("s3", region_name=bucket["bucket_region"])
                configurations, token = [], None
                while True:
                    request = {"Bucket": name}
                    if token:
                        request["ContinuationToken"] = token
                    page = regional_s3.list_bucket_metrics_configurations(**request)
                    configurations.extend(page.get("MetricsConfigurationList", []))
                    if not page.get("IsTruncated"):
                        break
                    token = page.get("NextContinuationToken")
                    if not token:
                        raise ValueError("Truncated S3 metrics response omitted continuation token")
                bucket["request_metrics_configurations"] = configurations
                bucket["request_metrics_collection_status"] = "available" if configurations else "not_enabled"
                operation_status["ListBucketMetricsConfigurations"] = "succeeded"
            except Exception as exc:
                bucket["request_metrics_collection_status"] = "unavailable"
                operation_status["ListBucketMetricsConfigurations"] = "partial"
                errors.append(_error("S3Bucket", name, "ListBucketMetricsConfigurations", exc))
        else:
            bucket["request_metrics_collection_status"] = "not_requested"
        if include_research_extensions:
            notifications = collect(f"GetBucketNotificationConfiguration:{name}", "S3Bucket", name,
                lambda name=name: bucket_s3.get_bucket_notification_configuration(Bucket=name), {})
            bucket["lambda_notifications"] = [
                {"lambda_arn": item.get("LambdaFunctionArn"), "events": item.get("Events", []),
                 "filter": item.get("Filter"), "id": item.get("Id")}
                for item in (notifications.get("LambdaFunctionConfigurations", [])
                             if isinstance(notifications, dict) else [])
                if isinstance(item, dict) and item.get("LambdaFunctionArn")
            ]
    if not buckets and include_s3_inventory:
        for label in bucket_details:
            operation_status[label] = ("not_attempted_due_to_parent_failure"
                if operation_status.get("ListBuckets") == "failed" else "succeeded_empty_scope")
        if include_research_extensions:
            operation_status["GetBucketNotificationConfiguration"] = (
                "not_attempted_due_to_parent_failure" if operation_status.get("ListBuckets") == "failed"
                else "succeeded_empty_scope")

    extended = {"ebs_volumes": [], "lambda_functions": [], "lambda_event_source_mappings": [],
        "load_balancers": [], "load_balancer_target_groups": [], "load_balancer_listeners": []}
    iam_inventory = {"iam_users": [], "iam_groups": [], "iam_roles": [], "iam_policies": [],
        "iam_group_memberships": [], "iam_policy_attachments": [], "iam_inline_policy_names": []}
    audit_evidence = {"config_status": "not_requested", "config_recorder_status": [],
        "config_latest_items": [], "cloudtrail_events": []}
    if include_research_extensions or include_iam_inventory or include_audit_evidence:
        from extended_discovery import (collect_proposed_services, collect_iam_inventory,
                                        collect_audit_evidence)
    if include_research_extensions:
        extended = collect_proposed_services(session, region, collect)
    if include_iam_inventory:
        iam_inventory = collect_iam_inventory(session, collect)
    if include_audit_evidence:
        refs = []
        refs.extend({"type": kind, "id": item.get(key)} for kind, values, key in (
            ("VPC", vpcs, "VpcId"), ("Subnet", subnets, "SubnetId"),
            ("SecurityGroup", security_groups, "GroupId"), ("EC2Instance", instances, "InstanceId"),
            ("EBSVolume", extended["ebs_volumes"], "VolumeId"),
            ("LambdaFunction", extended["lambda_functions"], "FunctionName"),
            ("LoadBalancer", extended["load_balancers"], "LoadBalancerArn")) for item in values)
        refs.extend({"type": "S3Bucket", "id": item.get("Name")} for item in buckets)
        audit_evidence = collect_audit_evidence(session, region, refs, collect)

    return {"mode": "read_only", "aws_api_mutations_performed": False, "region": region,
        "account_id": identity.get("Account"), "caller_arn": identity.get("Arn"),
        "vpcs": vpcs, "subnets": subnets, "route_tables": route_tables,
        "security_groups": security_groups, "security_group_rules": security_group_rules,
        "network_interfaces": interfaces, "ec2_instances": instances,
        "iam_instance_profiles": iam_instance_profiles, "s3_buckets": buckets,
        **extended, **iam_inventory, "audit_evidence": audit_evidence,
        "operation_status": operation_status, "collection_errors": errors,
        "collection_status": "incomplete" if errors else "complete"}


def collect_multi_region_inventory(session, regions: List[str], vpc_ids: Optional[List[str]] = None,
                                   include_iam_instance_profiles: bool = False,
                                   include_s3_request_metrics: bool = False,
                                   include_research_extensions: bool = True,
                                   include_iam_inventory: bool = False,
                                   include_audit_evidence: bool = False) -> Dict[str, Any]:
    results, errors = [], []
    selected = sorted(set(regions or [session.region_name or DEFAULT_REGION]))
    for index, region in enumerate(selected):
        try:
            regional = session if region == session.region_name else boto3.Session(
                region_name=region, profile_name=getattr(session, "profile_name", None))
            result = collect_inventory(regional, vpc_ids=vpc_ids,
                include_iam_instance_profiles=include_iam_instance_profiles,
                include_s3_request_metrics=include_s3_request_metrics,
                include_research_extensions=include_research_extensions,
                include_iam_inventory=include_iam_inventory,
                include_s3_inventory=(index == 0),
                include_audit_evidence=include_audit_evidence)
            results.append(result)
        except Exception as exc:
            errors.append({"region": region, "operation": "RegionScan", "status": "unavailable",
                           "reason": safe_error_message(exc)})
    # S3 bucket listing is account-wide. Collect it once, then place each bucket
    # only in the regional inventory matching its own bucket location.
    account_operation_status = {}
    unscanned_s3_buckets = []
    account_errors = []
    if results:
        source = results[0]
        all_buckets = source.get("s3_buckets", [])
        source["s3_buckets"] = []
        region_by_name = {item.get("region"): item for item in results}
        bucket_region_by_name = {item.get("Name"): item.get("bucket_region")
                                 for item in all_buckets if item.get("Name")}
        s3_status_keys = {"ListBuckets", "GetBucketVersioning", "GetBucketPolicyStatus",
                          "GetBucketAcl", "GetPublicAccessBlock", "GetBucketEncryption",
                          "GetBucketLocation", "ListBucketMetricsConfigurations",
                          "GetBucketNotificationConfiguration"}
        account_operation_status = {key: value for key, value in source.get("operation_status", {}).items()
                                    if key in s3_status_keys or key.startswith("GetBucketNotificationConfiguration:")}
        for item in results:
            item["s3_buckets"] = []
            item["operation_status"] = {key: value for key, value in item.get("operation_status", {}).items()
                                        if key not in s3_status_keys and
                                        not key.startswith("GetBucketNotificationConfiguration:")}
        for bucket in all_buckets:
            destination = region_by_name.get(bucket.get("bucket_region"))
            if destination is None:
                unscanned_s3_buckets.append(bucket)
            else:
                destination["s3_buckets"].append(bucket)
        source_errors = list(source.get("collection_errors", []))
        for item in results:
            item["collection_errors"] = [error for error in item.get("collection_errors", [])
                                         if error.get("resource_type") != "S3Bucket"]
        for error in source_errors:
            if error.get("resource_type") == "S3Bucket":
                destination = region_by_name.get(bucket_region_by_name.get(error.get("resource_id")))
                if destination is not None:
                    destination.setdefault("collection_errors", []).append(error)
                else:
                    account_errors.append(error)
        for item in results:
            item["collection_status"] = "incomplete" if item.get("collection_errors") else "complete"
    errors.extend(account_errors)
    scope_coverage = build_scope_coverage(results, account_operation_status, errors,
        include_research_extensions=include_research_extensions,
        include_iam_instance_profiles=include_iam_instance_profiles,
        include_iam_inventory=include_iam_inventory,
        include_audit_evidence=include_audit_evidence,
        include_s3_request_metrics=include_s3_request_metrics)
    return {"schema_version": 1, "mode": "read_only", "aws_api_mutations_performed": False,
            "regions": results, "collection_errors": errors,
            "account_operation_status": account_operation_status,
            "scope_coverage": scope_coverage,
            "s3_buckets_outside_selected_regions": unscanned_s3_buckets,
            "collection_status": "incomplete" if errors or any(x["collection_status"] != "complete" for x in results) else "complete"}
