"""Read-only CloudWatch metric collection and deterministic alert generation."""
from datetime import datetime, timedelta, timezone
from botocore.exceptions import BotoCoreError, ClientError


# Native metrics are reported as observations. Only metrics with a stable,
# broadly applicable limit receive an alert threshold; workload-specific
# capacity metrics remain informational until an operator configures a baseline.
METRIC_SPECS = {
    "EC2Instance": [
        {"namespace": "AWS/EC2", "metric": "CPUUtilization", "dimension": "InstanceId", "statistic": "Average", "unit": "Percent", "threshold": 90.0},
        {"namespace": "AWS/EC2", "metric": "StatusCheckFailed", "dimension": "InstanceId", "statistic": "Maximum", "unit": "Count", "threshold": 1.0},
        {"namespace": "AWS/EC2", "metric": "StatusCheckFailed_Instance", "dimension": "InstanceId", "statistic": "Maximum", "unit": "Count", "threshold": 1.0},
        {"namespace": "AWS/EC2", "metric": "StatusCheckFailed_System", "dimension": "InstanceId", "statistic": "Maximum", "unit": "Count", "threshold": 1.0},
        {"namespace": "AWS/EC2", "metric": "StatusCheckFailed_AttachedEBS", "dimension": "InstanceId", "statistic": "Maximum", "unit": "Count", "threshold": 1.0},
        {"namespace": "AWS/EC2", "metric": "NetworkIn", "dimension": "InstanceId", "statistic": "Sum", "unit": "Bytes"},
        {"namespace": "AWS/EC2", "metric": "NetworkOut", "dimension": "InstanceId", "statistic": "Sum", "unit": "Bytes"},
        {"namespace": "AWS/EC2", "metric": "DiskReadBytes", "dimension": "InstanceId", "statistic": "Sum", "unit": "Bytes"},
        {"namespace": "AWS/EC2", "metric": "DiskWriteBytes", "dimension": "InstanceId", "statistic": "Sum", "unit": "Bytes"},
        {"namespace": "AWS/EC2", "metric": "DiskReadOps", "dimension": "InstanceId", "statistic": "Sum", "unit": "Count"},
        {"namespace": "AWS/EC2", "metric": "DiskWriteOps", "dimension": "InstanceId", "statistic": "Sum", "unit": "Count"},
        {"namespace": "AWS/EC2", "metric": "EBSReadBytes", "dimension": "InstanceId", "statistic": "Sum", "unit": "Bytes"},
        {"namespace": "AWS/EC2", "metric": "EBSWriteBytes", "dimension": "InstanceId", "statistic": "Sum", "unit": "Bytes"},
    ],
    "S3Bucket": [
        {"namespace": "AWS/S3", "metric": "NumberOfObjects", "dimensions": [("BucketName", None), ("StorageType", "AllStorageTypes")], "statistic": "Average", "unit": "Count", "period": 86400, "daily": True},
        {"namespace": "AWS/S3", "metric": "BucketSizeBytes", "dimensions": [("BucketName", None), ("StorageType", "StandardStorage")], "statistic": "Average", "unit": "Bytes", "period": 86400, "daily": True},
    ],
    "EBSVolume": [
        {"namespace": "AWS/EBS", "metric": name, "dimension": "VolumeId", "statistic": stat, "unit": unit}
        for name, stat, unit in (
            ("VolumeReadBytes", "Sum", "Bytes"), ("VolumeWriteBytes", "Sum", "Bytes"),
            ("VolumeReadOps", "Sum", "Count"), ("VolumeWriteOps", "Sum", "Count"),
            ("VolumeQueueLength", "Average", "Count"))
    ],
    "LambdaFunction": [
        {"namespace": "AWS/Lambda", "metric": name, "dimension": "FunctionName",
         "dimension_value_field": "name", "statistic": stat, "unit": unit, **extra}
        for name, stat, unit, extra in (
            ("Invocations", "Sum", "Count", {}), ("Errors", "Sum", "Count", {}),
            ("Throttles", "Sum", "Count", {}),
            ("Duration", "Average", "Milliseconds", {}),
            ("ConcurrentExecutions", "Maximum", "Count", {}))
    ],
}

VPC_METRICS = [
    {"namespace": "AWS/EC2", "metric": "NetworkAddressUsage", "dimensions": [("Per-VPC Metrics", None)], "statistic": "Maximum", "unit": "Count", "period": 86400, "daily": True},
    {"namespace": "AWS/EC2", "metric": "NetworkAddressUsagePeered", "dimensions": [("Per-VPC Metrics", None)], "statistic": "Maximum", "unit": "Count", "period": 86400, "daily": True},
]

S3_REQUEST_METRICS = [
    {"metric": name, "statistic": stat, "unit": unit, "period": 60}
    for name, stat, unit in (
        ("AllRequests", "Sum", "Count"), ("GetRequests", "Sum", "Count"),
        ("PutRequests", "Sum", "Count"), ("DeleteRequests", "Sum", "Count"),
        ("4xxErrors", "Sum", "Count"), ("5xxErrors", "Sum", "Count"),
        ("BytesDownloaded", "Sum", "Bytes"), ("BytesUploaded", "Sum", "Bytes"),
        ("FirstByteLatency", "Average", "Milliseconds"),
        ("TotalRequestLatency", "Average", "Milliseconds"),
    )
]

METRIC_COVERAGE = {
    "EC2Instance": {"status": "supported", "metrics": ["CPUUtilization", "StatusCheckFailed", "StatusCheckFailed_Instance", "StatusCheckFailed_System", "StatusCheckFailed_AttachedEBS", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes", "DiskReadOps", "DiskWriteOps", "EBSReadBytes", "EBSWriteBytes"], "note": "DiskRead/DiskWrite metrics cover instance-store volumes; absent datapoints are not interpreted as zero."},
    "S3Bucket": {"status": "supported", "metrics": ["NumberOfObjects", "BucketSizeBytes (StandardStorage only)"], "note": "Daily storage metrics. Optional one-minute request metrics require an existing bucket metrics configuration and explicit opt-in."},
    "VPC": {"status": "conditional", "metrics": ["NetworkAddressUsage", "NetworkAddressUsagePeered"], "note": "Collected only when per-VPC network address usage metrics are already enabled."},
    "Subnet": {"status": "configuration_only", "note": "No direct default CloudWatch metric is collected per subnet."},
    "RouteTable": {"status": "configuration_only", "note": "No direct default CloudWatch metric is collected per route table."},
    "SecurityGroup": {"status": "configuration_only", "note": "No direct default CloudWatch metric is collected per security group."},
    "NetworkInterface": {"status": "configuration_only", "note": "Default EC2 network counters are instance-level, not per network interface."},
    "EBSVolume": {"status": "supported", "metrics": ["VolumeReadBytes", "VolumeWriteBytes", "VolumeReadOps", "VolumeWriteOps", "VolumeQueueLength"], "note": "AWS/EBS volume metrics are available while attached; unattached volumes and missing samples are not treated as idle or healthy."},
    "LambdaFunction": {"status": "supported", "metrics": ["Invocations", "Errors", "Throttles", "Duration", "ConcurrentExecutions"], "note": "CloudWatch metrics may be sparse when functions are not invoked; no-data is not interpreted as healthy."},
    "LoadBalancer": {"status": "configuration_and_target_health", "note": "Target health is read from ELBv2; it is a point-in-time AWS health report, not proof of customer impact."},
    "TargetGroup": {"status": "target_health_only", "note": "ELBv2 target health is reported as a point-in-time observation; no target health does not prove availability."},
    "LoadBalancerListener": {"status": "configuration_only", "note": "Listener rules are configuration evidence; request flow is not observed."},
    "IAMUser": {"status": "inventory_only", "note": "Identity metadata and policy attachments do not establish effective permissions."},
    "IAMGroup": {"status": "inventory_only", "note": "Group membership and policy attachments do not establish effective permissions."},
    "IAMRole": {"status": "inventory_only", "note": "Role metadata and policy attachments do not establish effective permissions."},
    "IAMPolicy": {"status": "attachment_metadata_only", "note": "Policy documents are not collected or evaluated."},
    "IAMInlinePolicy": {"status": "name_only", "note": "Inline policy names are collected; policy documents are not collected or evaluated."},
    "ExternalEventSource": {"status": "reference_only", "note": "Referenced by Lambda event-source configuration; not separately discovered."},
    "ExternalTarget": {"status": "reference_only", "note": "Registered target is outside supported target discovery; not separately discovered."},
}


def _metric_request(resource, spec, default_region, start_time, end_time, period):
    metric_region = resource.get("region") or default_region
    metric_start, metric_end = start_time, end_time
    metric_period = spec.get("period", period)
    dimensions_spec = spec.get("dimensions")
    if dimensions_spec is None:
        dimensions_spec = [(spec["dimension"], None)]
    dimensions = [{"Name": name, "Value": value if value is not None else resource.get(spec.get("dimension_value_field"), resource["id"])}
                  for name, value in dimensions_spec]
    if spec.get("daily"):
        metric_start = end_time - timedelta(days=3)
    return metric_region, metric_start, metric_end, metric_period, dimensions


def _collect_one(session, resource, spec, start_time, end_time, period, signals, errors,
                 threshold_overrides=None):
    metric = spec["metric"]
    if resource.get("type") == "S3Bucket" and not resource.get("region"):
        errors.append({"resource_id": resource.get("id"), "metric": metric, "status": "unavailable",
                      "reason": "Bucket region was not discovered; refusing to query an assumed region."})
        return
    region, metric_start, metric_end, metric_period, dimensions = _metric_request(
        resource, spec, session.region_name, start_time, end_time, period)
    try:
        cloudwatch = session.client("cloudwatch", region_name=region)
        response = cloudwatch.get_metric_statistics(Namespace=spec["namespace"], MetricName=metric,
            Dimensions=dimensions, StartTime=metric_start, EndTime=metric_end, Period=metric_period,
            Statistics=[spec["statistic"]], Unit=spec["unit"])
        points = response.get("Datapoints", [])
        configured_threshold = (threshold_overrides or {}).get(resource.get("type"), {}).get(metric)
        threshold = configured_threshold if configured_threshold is not None else spec.get("threshold")
        common = {"resource_id": resource["id"], "resource_type": resource["type"],
                  "namespace": spec["namespace"], "metric": metric, "region": region,
                  "dimensions": dimensions, "statistic": spec["statistic"], "unit": spec["unit"],
                  "threshold": threshold, "threshold_source": ("operator_config" if configured_threshold is not None
                      else ("default" if spec.get("threshold") is not None else None)),
                  "window_start": metric_start.isoformat(),
                  "window_end": metric_end.isoformat(), "period_seconds": metric_period,
                  **({"filter_id": spec["filter_id"]} if spec.get("filter_id") else {})}
        if not points:
            signals.append({**common, "status": "no_data"})
        for point in points:
            value = point.get(spec["statistic"])
            if value is None:
                # A malformed or mismatched response is unavailable, never zero or healthy.
                errors.append({"resource_id": resource["id"], "metric": metric, "status": "unavailable",
                               "reason": f"CloudWatch datapoint omitted requested statistic {spec['statistic']}."})
                continue
            sample = {**common, "status": "available", "timestamp": str(point.get("Timestamp")), "value": value}
            if spec["statistic"] == "Average":
                sample["average"] = value  # Backward compatibility for existing consumers.
            signals.append(sample)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        errors.append({"resource_id": resource.get("id"), "metric": metric, "status": "unavailable",
                       "reason": f"AWS request failed ({code}); check CloudWatch permissions, region, and metric dimensions."})
    except BotoCoreError:
        errors.append({"resource_id": resource.get("id"), "metric": metric, "status": "unavailable",
                       "reason": "AWS connection or credential resolution failed; check local AWS configuration."})
    except Exception as exc:
        errors.append({"resource_id": resource.get("id"), "metric": metric, "status": "unavailable",
                       "reason": type(exc).__name__})


def _collect_vpc_metrics(session, resource, start_time, end_time, period, signals, errors, coverage,
                         threshold_overrides=None):
    vpc_id = resource["id"]
    region = resource.get("region") or session.region_name
    try:
        ec2 = session.client("ec2", region_name=region)
        response = ec2.describe_vpc_attribute(VpcId=vpc_id, Attribute="enableNetworkAddressUsageMetrics")
        enabled = response.get("EnableNetworkAddressUsageMetrics", {}).get("Value") is True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        reason = f"Could not check whether VPC metrics are enabled ({code}); requires ec2:DescribeVpcAttribute."
        coverage.append({"resource_type": "VPC", "resource_id": vpc_id, "region": region, "status": "unavailable",
                         "reason": reason})
        errors.append({"resource_id": vpc_id, "resource_type": "VPC", "metric": "VPC metric enablement",
                       "operation": "DescribeVpcAttribute", "status": "unavailable", "reason": reason})
        return
    except (BotoCoreError, Exception) as exc:
        reason = f"Could not check whether VPC metrics are enabled ({type(exc).__name__})."
        coverage.append({"resource_type": "VPC", "resource_id": vpc_id, "region": region, "status": "unavailable",
                         "reason": reason})
        errors.append({"resource_id": vpc_id, "resource_type": "VPC", "metric": "VPC metric enablement",
                       "operation": "DescribeVpcAttribute", "status": "unavailable", "reason": reason})
        return
    if not enabled:
        coverage.append({"resource_type": "VPC", "resource_id": vpc_id, "region": region, "status": "not_enabled",
                         "reason": "VPC network address usage metrics are not enabled; CloudBlast did not change this setting."})
        return
    coverage.append({"resource_type": "VPC", "resource_id": vpc_id, "region": region, "status": "enabled"})
    vpc_resource = {**resource, "region": region}
    for spec in VPC_METRICS:
        _collect_one(session, vpc_resource, spec, start_time, end_time, period, signals, errors,
                     threshold_overrides)


def collect_live_signals(session, dependency_map, start_time, end_time, period=300,
                         threshold_overrides=None):
    """Collect supported metrics; individual access failures do not abort a run."""
    signals, errors, vpc_coverage, s3_request_coverage = [], [], [], []
    resource_types = {r.get("type") for r in dependency_map.get("resources", [])}
    for resource in dependency_map.get("resources", []):
        for spec in METRIC_SPECS.get(resource.get("type"), []):
            _collect_one(session, resource, spec, start_time, end_time, period, signals, errors,
                         threshold_overrides)
        if resource.get("type") == "S3Bucket":
            request_status = resource.get("request_metrics_collection_status", "not_requested")
            configurations = resource.get("request_metrics_configurations") or []
            bucket_status = "not_requested" if request_status == "not_requested" else request_status
            bucket_reason = None
            if request_status == "available" and configurations:
                bucket_status = "available"
                for configuration in configurations:
                    filter_id = configuration.get("Id") if isinstance(configuration, dict) else None
                    if not filter_id:
                        bucket_status = "unavailable"
                        bucket_reason = "Metrics configuration had no filter ID; request metrics were not queried."
                        continue
                    for request_spec in S3_REQUEST_METRICS:
                        spec = {"namespace": "AWS/S3", "metric": request_spec["metric"],
                            "dimensions": [("BucketName", resource["id"]), ("FilterId", filter_id)],
                            "statistic": request_spec["statistic"], "unit": request_spec["unit"],
                            "period": request_spec["period"], "filter_id": filter_id}
                        _collect_one(session, resource, spec, start_time, end_time, period, signals, errors,
                                     threshold_overrides)
            if request_status == "available" and not configurations:
                bucket_status = "not_enabled"
            coverage_item = {"resource_id": resource.get("id"), "status": bucket_status}
            if bucket_reason:
                coverage_item["reason"] = bucket_reason
            s3_request_coverage.append(coverage_item)
        if resource.get("type") == "VPC":
            _collect_vpc_metrics(session, resource, start_time, end_time, period, signals, errors, vpc_coverage,
                                 threshold_overrides)
    coverage = {key: value for key, value in METRIC_COVERAGE.items() if key in resource_types}
    if "S3Bucket" in resource_types:
        coverage["S3Bucket"] = {**METRIC_COVERAGE["S3Bucket"],
            "request_metrics": {"metrics": [item["metric"] for item in S3_REQUEST_METRICS],
                                "resources": s3_request_coverage}}
    if "VPC" in resource_types:
        coverage["VPC"] = {**METRIC_COVERAGE["VPC"], "resources": vpc_coverage}
    unavailable_request_metrics = any(item.get("status") == "unavailable" for item in s3_request_coverage)
    return {"schema_version": 1, "mode": "read_only", "generated_at": datetime.now(timezone.utc).isoformat(),
            "signals": signals, "collection_errors": errors, "metric_coverage": coverage,
            "collection_status": "incomplete" if errors or unavailable_request_metrics or any(v["status"] == "unavailable" for v in vpc_coverage) else "complete"}


def signals_to_alerts(signal_report):
    alerts = []
    for signal in signal_report.get("signals", []):
        value = signal.get("value", signal.get("average"))
        if (signal.get("status") == "available" and signal.get("threshold") is not None
                and value is not None and value >= signal["threshold"]):
            alerts.append({"finding_id": "LIVE-" + signal["resource_id"] + "-" + signal["metric"], "code": "LIVE_METRIC_THRESHOLD",
                # Operator capacity limits express a condition to review, not
                # a universal high-severity outage classification.
                "severity": "MEDIUM" if signal.get("threshold_source") == "operator_config" else "HIGH",
                "category": "availability", "resource_id": signal["resource_id"], "resource_type": signal["resource_type"],
                "title": f"{signal['metric']} threshold exceeded", "description": "A read-only CloudWatch signal exceeded its configured threshold.",
                "evidence": signal, "recommendation": "Validate workload demand and recent changes before taking action."})
    return alerts
