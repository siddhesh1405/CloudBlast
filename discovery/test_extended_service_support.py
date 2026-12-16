from datetime import datetime, timezone

from dependency_graph import DependencyGraph
from detection.detection_engine import run_detection
from extended_discovery import collect_iam_inventory, collect_proposed_services, collect_audit_evidence
from live_integration import inventory_to_dependency_map
from monitoring.live_monitoring import METRIC_SPECS, collect_live_signals, signals_to_alerts


class Pager:
    def __init__(self, data):
        self.data = data

    def paginate(self, **kwargs):
        if isinstance(self.data, Exception):
            raise self.data
        return iter(self.data)


class Client:
    def __init__(self, pages=None, responses=None):
        self.pages = pages or {}
        self.responses = responses or {}
        self.requests = []

    def get_paginator(self, operation):
        self.requests.append(("paginate", operation))
        return Pager(self.pages.get(operation, [{}]))

    def describe_target_health(self, **request):
        self.requests.append(("describe_target_health", request))
        response = self.responses.get("describe_target_health", {})
        if isinstance(response, Exception):
            raise response
        return response

    def describe_configuration_recorder_status(self):
        response = self.responses.get("describe_configuration_recorder_status", {})
        if isinstance(response, Exception):
            raise response
        return response


class Session:
    region_name = "eu-north-1"

    def __init__(self, clients):
        self.clients = clients

    def client(self, name, **kwargs):
        return self.clients[name]


def collector_status():
    statuses, errors = {}, []

    def collect(label, resource_type, resource_id, callback, default):
        try:
            value = callback()
            statuses[label] = "succeeded"
            return value
        except Exception as error:
            statuses[label] = "failed"
            errors.append({"resource_type": resource_type, "resource_id": resource_id,
                           "operation": label, "error": type(error).__name__})
            return default
    return collect, statuses, errors


def test_proposed_services_collect_safe_ebs_lambda_and_load_balancer_evidence():
    ec2 = Client({"describe_volumes": [{"Volumes": [{"VolumeId": "vol-1", "Size": 20,
        "State": "in-use", "Encrypted": False, "Attachments": [{"InstanceId": "i-1", "State": "attached"}],
        "Tags": [{"Key": "secret-ish", "Value": "not needed"}]}]}]})
    lambda_client = Client({"list_functions": [{"Functions": [{"FunctionName": "worker",
        "FunctionArn": "arn:aws:lambda:eu-north-1:123456789012:function:worker", "Runtime": "python3.12",
        "Role": "arn:aws:iam::123456789012:role/worker", "State": "Active", "LastUpdateStatus": "Successful",
        "VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]},
        "Environment": {"Variables": {"TOKEN": "must-not-be-saved"}}, "Code": {"Location": "must-not-be-saved"}}]}],
        "list_event_source_mappings": [{"EventSourceMappings": [{"UUID": "map-1",
            "EventSourceArn": "arn:aws:sqs:eu-north-1:123456789012:queue", "FunctionArn": "arn:aws:lambda:eu-north-1:123456789012:function:worker",
            "State": "Enabled"}]}]})
    elbv2 = Client({"describe_load_balancers": [{"LoadBalancers": [{"LoadBalancerArn": "lb-arn",
        "LoadBalancerName": "web", "Type": "application", "Scheme": "internet-facing",
        "State": {"Code": "active"}, "VpcId": "vpc-1"}]}],
        "describe_target_groups": [{"TargetGroups": [{"TargetGroupArn": "tg-arn", "TargetGroupName": "web-targets",
            "TargetType": "instance", "Port": 80, "VpcId": "vpc-1", "LoadBalancerArns": ["lb-arn"]}]}],
        "describe_listeners": [{"Listeners": [{"ListenerArn": "listener-arn", "LoadBalancerArn": "lb-arn",
            "Port": 443, "Protocol": "HTTPS", "DefaultActions": [{"Type": "forward", "TargetGroupArn": "tg-arn"}]}]}]},
        {"describe_target_health": {"TargetHealthDescriptions": [{"Target": {"Id": "i-1", "Port": 80},
            "TargetHealth": {"State": "unhealthy", "Reason": "Target.Timeout"}}]}})
    session = Session({"ec2": ec2, "lambda": lambda_client, "elbv2": elbv2})
    collect, statuses, errors = collector_status()
    report = collect_proposed_services(session, "eu-north-1", collect)
    assert report["ebs_volumes"][0]["Encrypted"] is False
    assert "Tags" not in report["ebs_volumes"][0]
    assert "Environment" not in report["lambda_functions"][0]
    assert "Code" not in report["lambda_functions"][0]
    assert report["lambda_event_source_mappings"][0]["State"] == "Enabled"
    assert report["load_balancer_target_groups"][0]["TargetHealthDescriptions"][0]["TargetHealth"]["State"] == "unhealthy"
    assert statuses and not errors


def test_service_graph_maps_observed_attachments_and_keeps_external_targets_labeled():
    inventory = {"region": "eu-north-1", "ec2_instances": [{"InstanceId": "i-1"}],
        "subnets": [{"SubnetId": "subnet-1"}], "security_groups": [{"GroupId": "sg-1"}],
        "ebs_volumes": [{"VolumeId": "vol-1", "Encrypted": False,
            "Attachments": [{"InstanceId": "i-1", "State": "attached"}]}],
        "lambda_functions": [{"FunctionName": "worker", "FunctionArn": "lambda-arn", "Role": "role-arn",
            "State": "Failed", "VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}}],
        "lambda_event_source_mappings": [{"UUID": "map-1", "EventSourceArn": "queue-arn",
            "FunctionArn": "lambda-arn", "State": "Enabled"}],
        "load_balancers": [{"LoadBalancerArn": "lb-arn", "LoadBalancerName": "web", "Type": "application"}],
        "load_balancer_target_groups": [{"TargetGroupArn": "tg-arn", "TargetGroupName": "web",
            "TargetType": "instance", "LoadBalancerArns": ["lb-arn"], "TargetHealthDescriptions": [
                {"Target": {"Id": "i-1", "Port": 80}, "TargetHealth": {"State": "unhealthy", "Reason": "Target.Timeout"}}]},
            {"TargetGroupArn": "tg-ip-arn", "TargetGroupName": "external", "TargetType": "ip",
             "LoadBalancerArns": ["lb-arn"], "TargetHealthDescriptions": [
                {"Target": {"Id": "10.0.0.9", "Port": 80}, "TargetHealth": {"State": "healthy"}}]}],
        "load_balancer_listeners": [{"ListenerArn": "listener-arn", "LoadBalancerArn": "lb-arn",
            "Port": 443, "Protocol": "HTTPS", "DefaultActions": [{"TargetGroupArn": "tg-arn"}]}]}
    graph = inventory_to_dependency_map(inventory)
    validation = DependencyGraph(graph).validation_report()
    assert validation["unsupported_relationship_count"] == 0
    relationships = {edge["relationship"] for edge in graph["dependencies"]}
    assert {"uses", "assumes_role", "triggers", "forwards_to", "registers_target", "has_listener"} <= relationships
    assert next(item for item in graph["resources"] if item["id"] == "10.0.0.9")["discovered"] is False
    paths = DependencyGraph(graph).possible_impact_paths("EC2Instance", "i-1")
    assert any(item["resource_type"] == "LoadBalancer" and item["confirmed_impact"] is False for item in paths)
    assert all(step["evidence_source"] and step["confidence"] for item in paths for step in item["path"])


def test_iam_inventory_maps_membership_and_attached_policies_without_claiming_effective_access():
    iam = Client({
        "list_users": [{"Users": [{"UserName": "analyst", "Arn": "user-arn", "Path": "/"}]}],
        "list_groups": [{"Groups": [{"GroupName": "readers", "Arn": "group-arn", "Path": "/"}]}],
        "list_roles": [{"Roles": [{"RoleName": "app", "Arn": "role-arn", "Path": "/"}]}],
        "list_policies": [{"Policies": [{"PolicyName": "local-read", "Arn": "policy-arn", "Path": "/",
            "AttachmentCount": 2}]}],
        "list_groups_for_user": [{"Groups": [{"GroupName": "readers", "Arn": "group-arn"}]}],
        "list_attached_user_policies": [{"AttachedPolicies": [{"PolicyName": "local-read", "PolicyArn": "policy-arn"}]}],
        "list_user_policies": [{"PolicyNames": ["inline-user"]}],
        "list_attached_group_policies": [{"AttachedPolicies": []}], "list_group_policies": [{"PolicyNames": []}],
        "list_attached_role_policies": [{"AttachedPolicies": []}], "list_role_policies": [{"PolicyNames": []}],
    })
    collect, statuses, errors = collector_status()
    inventory = collect_iam_inventory(Session({"iam": iam}), collect)
    graph = inventory_to_dependency_map(inventory)
    assert {resource["type"] for resource in graph["resources"]} >= {"IAMUser", "IAMGroup", "IAMRole", "IAMPolicy", "IAMInlinePolicy"}
    assert {edge["relationship"] for edge in graph["dependencies"]} >= {"belongs_to", "policy_attached", "inline_policy_named"}
    assert "SimulatePrincipalPolicy" not in statuses
    assert DependencyGraph(graph).possible_impact_paths("IAMPolicy", "policy-arn") == []
    assert not errors


def test_audit_collection_is_read_only_bounded_and_reports_config_not_recording():
    class CloudTrail(Client):
        pass
    cloudtrail = CloudTrail({"lookup_events": [{"Events": [{"EventId": "event-1", "EventName": "RunInstances",
        "EventSource": "ec2.amazonaws.com", "ReadOnly": "false", "Resources": []}]}]})
    config = Client(responses={"describe_configuration_recorder_status": {"ConfigurationRecordersStatus": []}})
    collect, statuses, errors = collector_status()
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    report = collect_audit_evidence(Session({"config": config, "cloudtrail": cloudtrail}), "eu-north-1",
                                     [], collect, now=now)
    assert report["config_status"] == "not_recording"
    assert [event["EventName"] for event in report["cloudtrail_events"]] == ["RunInstances"]
    assert report["cloudtrail_window_start"].startswith("2025-12-31T00:00:00")
    assert statuses["LookupEvents"] == "succeeded"
    assert not errors


def test_extension_permission_failure_is_reported_without_claiming_service_healthy():
    unavailable = RuntimeError("AWS permission denied")
    ec2 = Client({"describe_volumes": unavailable})
    lambda_client = Client({"list_functions": [{"Functions": []}],
                            "list_event_source_mappings": [{"EventSourceMappings": []}]})
    elbv2 = Client({"describe_load_balancers": [{"LoadBalancers": []}]})
    collect, statuses, errors = collector_status()
    report = collect_proposed_services(Session({"ec2": ec2, "lambda": lambda_client, "elbv2": elbv2}),
                                       "eu-north-1", collect)
    assert statuses["DescribeVolumes"] == "failed"
    assert errors[0]["operation"] == "DescribeVolumes"
    assert report["ebs_volumes"] == []
    # The empty fallback inventory is not labelled as a successful EBS scan.
    assert "DescribeVolumes" not in statuses or statuses["DescribeVolumes"] == "failed"


def test_extended_detectors_require_explicit_negative_or_failed_evidence():
    graph = {"resources": [
        {"type": "EBSVolume", "id": "vol-clear", "encrypted": False},
        {"type": "EBSVolume", "id": "vol-unknown"},
        {"type": "LambdaFunction", "id": "lambda-bad", "state": "Failed"},
        {"type": "LambdaFunction", "id": "lambda-good", "state": "Active"},
        {"type": "TargetGroup", "id": "tg-bad", "health_observation_status": "available",
         "unhealthy_targets": [{"target_id": "i-1", "reason": "Target.Timeout"}]},
        {"type": "TargetGroup", "id": "tg-unknown", "health_observation_status": "unavailable",
         "unhealthy_targets": []}], "dependencies": []}
    findings = run_detection(graph)["findings"]
    assert {item["code"] for item in findings} == {
        "EBS_VOLUME_UNENCRYPTED", "LAMBDA_FUNCTION_FAILED_STATE", "LOAD_BALANCER_UNHEALTHY_TARGETS"}
    assert all(item["remediation_status"].startswith("manual intervention required") for item in findings)


def test_new_service_metrics_use_resource_dimensions_and_keep_no_data_distinct():
    assert len(METRIC_SPECS["EBSVolume"]) == 5
    assert len(METRIC_SPECS["LambdaFunction"]) == 5

    class EmptyMetrics:
        region_name = "eu-north-1"
        def __init__(self): self.requests = []
        def client(self, name, **kwargs):
            owner = self
            class CloudWatch:
                def get_metric_statistics(self, **request):
                    owner.requests.append(request)
                    return {"Datapoints": []}
            return CloudWatch()

    session = EmptyMetrics()
    report = collect_live_signals(session, {"resources": [
        {"type": "EBSVolume", "id": "vol-1", "region": "eu-north-1"},
        {"type": "LambdaFunction", "id": "lambda-arn", "name": "worker", "region": "eu-north-1"}]},
        datetime.now(timezone.utc), datetime.now(timezone.utc))
    assert all(signal["status"] == "no_data" for signal in report["signals"])
    assert any(request["Dimensions"] == [{"Name": "FunctionName", "Value": "worker"}] for request in session.requests)
    assert all(not alert for alert in signals_to_alerts(report))


def test_lambda_metric_alerts_need_operator_thresholds():
    class LambdaSamples:
        region_name = "eu-north-1"
        def client(self, name, **kwargs):
            class CloudWatch:
                def get_metric_statistics(self, **request):
                    metric, statistic = request["MetricName"], request["Statistics"][0]
                    values = {"Invocations": 4, "Errors": 2, "Throttles": 1,
                              "Duration": 120, "ConcurrentExecutions": 1}
                    return {"Datapoints": [{"Timestamp": "2026-01-01T00:00:00Z",
                                             statistic: values[metric]}]}
            return CloudWatch()

    now = datetime.now(timezone.utc)
    graph = {"resources": [{"type": "LambdaFunction", "id": "lambda-arn", "name": "worker"}]}
    default = collect_live_signals(LambdaSamples(), graph, now, now)
    assert signals_to_alerts(default) == []
    configured = collect_live_signals(LambdaSamples(), graph, now, now,
        threshold_overrides={"LambdaFunction": {"Errors": 2, "Throttles": 3}})
    alerts = signals_to_alerts(configured)
    assert [item["evidence"]["metric"] for item in alerts] == ["Errors"]
    assert alerts[0]["evidence"]["threshold_source"] == "operator_config"
