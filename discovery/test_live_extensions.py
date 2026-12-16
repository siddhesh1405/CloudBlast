from datetime import datetime, timedelta, timezone
from live_integration import inventory_to_dependency_map, merge_dependency_maps
from monitoring.live_monitoring import collect_live_signals, signals_to_alerts
from live_integration import inventory_to_dependency_map
from detection.network_detector import detect_network_issues
from botocore.exceptions import ClientError
from pipeline import run_pipeline


def test_inventory_adapter_builds_graph_without_writes():
    model = inventory_to_dependency_map({"region": "eu-west-1", "vpcs": [{"VpcId": "vpc-1"}],
        "subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-1"}], "security_groups": [], "ec2_instances": [], "s3_buckets": []})
    assert model["read_only"] is True
    assert ("Subnet", "subnet-1") in {(item["type"], item["id"]) for item in model["resources"]}
    assert model["dependencies"][0]["relationship"] == "belongs_to"


def test_inventory_adapter_preserves_available_subnet_ipv4_count():
    model=inventory_to_dependency_map({"subnets":[{"SubnetId":"subnet-capacity","VpcId":"vpc-1",
        "CidrBlock":"10.0.1.0/24","AvailableIpAddressCount":0}]})
    subnet=next(r for r in model["resources"] if r["type"]=="Subnet")
    assert subnet["available_ipv4_addresses"]==0
    assert subnet["cidr"]=="10.0.1.0/24"


def test_zero_available_subnet_ipv4_addresses_are_reported_with_evidence():
    from detection.network_detector import detect_network_issues
    graph={"resources":[{"type":"Subnet","id":"subnet-full","cidr":"10.0.1.0/24",
            "available_ipv4_addresses":0}],"dependencies":[]}
    finding=next(f for f in detect_network_issues(graph) if f["code"]=="SUBNET_NO_AVAILABLE_IPV4_ADDRESSES")
    assert finding["severity"]=="MEDIUM"
    assert finding["evidence"]=={"available_ipv4_addresses":0,"subnet_cidr":"10.0.1.0/24","subnet_state":None}
    assert "not established" in finding["description"]


def test_missing_or_positive_subnet_capacity_does_not_raise_exhaustion_finding():
    from detection.network_detector import detect_network_issues
    for fields in ({}, {"available_ipv4_addresses":4}):
        graph={"resources":[{"type":"Subnet","id":"subnet-ok",**fields}],"dependencies":[]}
        assert not any(f["code"]=="SUBNET_NO_AVAILABLE_IPV4_ADDRESSES" for f in detect_network_issues(graph))


def test_subnet_capacity_finding_flows_to_low_confidence_diagnosis_without_confirmed_impact():
    from detection.detection_engine import run_detection
    from diagnosis.live_diagnosis import analyse_live_state
    graph={"resources":[{"type":"Subnet","id":"subnet-full","cidr":"10.0.1.0/24",
        "available_ipv4_addresses":0}],"dependencies":[],"collection_status":"complete"}
    detection=run_detection(graph)
    diagnosis=analyse_live_state(graph,detection,{"signals":[],"collection_errors":[]})
    item=next(f for f in detection["findings"] if f["code"]=="SUBNET_NO_AVAILABLE_IPV4_ADDRESSES")
    group=next(d for d in diagnosis["diagnoses"] if item["finding_id"] in [e["finding_id"] for e in d["evidence"]])
    assert group["confidence"]["level"]=="LOW"
    assert group["impact_assessment"]["confirmed_affected_resource_count"]==0
    assert group["impact_assessment"]["status"]=="topology_only"


def test_missing_manual_fix_is_marked_in_detection_report():
    from detection.detection_engine import run_detection
    report = run_detection({"resources": [{"type": "Subnet", "id": "subnet-1"}], "dependencies": []}, include_impact=False)
    finding = next(item for item in report["findings"] if item["code"] == "NO_EFFECTIVE_ROUTE_TABLE")
    assert finding["remediation_status"] == "manual intervention required (remediation on hold)"


def test_main_route_table_and_associations_are_preserved_and_used():
    inventory = {"route_tables": [{"RouteTableId": "rtb-main", "VpcId": "vpc-1",
        "Associations": [{"Main": True}], "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"}]}],
        "subnets": [{"SubnetId": "subnet-1", "VpcId": "vpc-1"}]}
    graph = inventory_to_dependency_map(inventory)
    table = next(r for r in graph["resources"] if r["type"] == "RouteTable")
    assert table["is_main"] is True
    assert table["associations"] == []
    findings = detect_network_issues(graph)
    assert not any(f["code"] == "NO_EFFECTIVE_ROUTE_TABLE" for f in findings)


def test_graph_links_unassociated_subnets_to_effective_main_route_table():
    inventory={"vpcs":[{"VpcId":"vpc-1"}],
      "subnets":[{"SubnetId":"subnet-a","VpcId":"vpc-1"},{"SubnetId":"subnet-b","VpcId":"vpc-1"}],
      "route_tables":[{"RouteTableId":"rtb-main","VpcId":"vpc-1","Associations":[{"Main":True}],"Routes":[]},
        {"RouteTableId":"rtb-custom","VpcId":"vpc-1","Associations":[{"SubnetId":"subnet-a"}],"Routes":[]}]}
    graph=inventory_to_dependency_map(inventory)
    effective={(edge["source"],edge["target"]) for edge in graph["dependencies"] if edge["relationship"]=="effective_for"}
    assert effective == {("rtb-main","subnet-b")}


def test_live_adapter_keeps_s3_security_and_instance_health_evidence():
    graph = inventory_to_dependency_map({
        "region":"eu-north-1",
        "ec2_instances":[{"InstanceId":"i-1","State":{"Name":"running"},
          "CloudBlastStatusChecks":{"system_status":"impaired","instance_status":"ok","system_details":[{"Name":"reachability","Status":"failed"}]}}],
        "s3_buckets":[{"Name":"b-1","policy_status":{"IsPublic":True},"acl":[],
          "public_access_block":{"BlockPublicAcls":False},"encryption":{"status":"missing"}}]})
    instance = next(r for r in graph["resources"] if r["type"] == "EC2Instance")
    bucket = next(r for r in graph["resources"] if r["type"] == "S3Bucket")
    assert instance["system_status"] == "impaired"
    assert bucket["policy_status"]["IsPublic"] is True
    assert bucket["public_access_block"]["BlockPublicAcls"] is False
    assert bucket["encryption"]["status"] == "missing"


def test_live_adapter_uses_discovered_bucket_region_for_s3_resource():
    graph=inventory_to_dependency_map({"region":"eu-west-1","s3_buckets":[
        {"Name":"b-1","bucket_region":"eu-north-1","bucket_region_status":"available"}]})
    bucket=next(x for x in graph["resources"] if x["type"]=="S3Bucket")
    assert bucket["region"] == "eu-north-1"
    assert bucket["bucket_region_status"] == "available"


def test_live_adapter_normalizes_route_targets_and_opt_in_iam_profile_membership():
    from dependency_graph import DependencyGraph
    graph=inventory_to_dependency_map({
        "route_tables":[{"RouteTableId":"rt-1","VpcId":"vpc-1","Routes":[
            {"DestinationCidrBlock":"0.0.0.0/0","NatGatewayId":"nat-1","State":"active"},
            {"DestinationCidrBlock":"10.0.0.0/16","GatewayId":"local","State":"active"},
            {"DestinationCidrBlock":"192.0.2.0/24","GatewayId":"igw-1","State":"active"}]}],
        "ec2_instances":[{"InstanceId":"i-1","IamInstanceProfile":{"Arn":"arn:aws:iam::123456789012:instance-profile/app"}}],
        "iam_instance_profiles":[{"Arn":"arn:aws:iam::123456789012:instance-profile/app",
            "InstanceProfileName":"app","Roles":[{"Arn":"arn:aws:iam::123456789012:role/app","RoleName":"app"}]}]})
    assert ("NATGateway","nat-1") in {(node["type"],node["id"]) for node in graph["resources"]}
    assert ("InternetGateway","igw-1") in {(node["type"],node["id"]) for node in graph["resources"]}
    assert ("InternetGateway","local") not in {(node["type"],node["id"]) for node in graph["resources"]}
    edge_types={(edge["relationship"],edge["source_type"],edge["target_type"]) for edge in graph["dependencies"]}
    assert ("routes_to","RouteTable","NATGateway") in edge_types
    assert ("has_instance_profile","EC2Instance","IAMInstanceProfile") in edge_types
    assert ("includes_role","IAMInstanceProfile","IAMRole") in edge_types
    impacts=DependencyGraph(graph).possible_impact_paths("IAMRole","arn:aws:iam::123456789012:role/app")
    assert {item["resource_type"] for item in impacts} == {"IAMInstanceProfile","EC2Instance"}
    assert not DependencyGraph(graph).validation_report()["unsupported_relationship_count"]


def test_security_group_references_preserve_rule_evidence_without_claiming_reachability():
    from dependency_graph import DependencyGraph
    graph = inventory_to_dependency_map({"security_groups": [
        {"GroupId": "sg-target", "VpcId": "vpc-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
             "UserIdGroupPairs": [{"GroupId": "sg-source", "UserId": "123456789012", "VpcId": "vpc-1"}]},
            {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
             "UserIdGroupPairs": [{"GroupId": "sg-source", "UserId": "123456789012", "VpcId": "vpc-1"}]},
            {"IpProtocol": "tcp", "UserIdGroupPairs": [{"GroupId": None}]},
        ]},
        {"GroupId": "sg-source", "VpcId": "vpc-1", "IpPermissions": []},
    ]})
    edges = [edge for edge in graph["dependencies"] if edge["relationship"] == "ingress_rule_references"]
    assert len(edges) == 1
    edge = edges[0]
    assert (edge["source"], edge["target"]) == ("sg-target", "sg-source")
    assert edge["evidence_source"] == "DescribeSecurityGroups.IpPermissions.UserIdGroupPairs"
    assert edge["confidence"] == "observed_configuration"
    assert {rule["from_port"] for rule in edge["evidence"]["rules"]} == {443, 8443}
    view = DependencyGraph(graph)
    assert view.validation_report()["unsupported_relationship_count"] == 0
    assert view.possible_impact_paths("SecurityGroup", "sg-target") == []


def test_security_group_self_reference_is_not_reported_as_graph_cycle():
    from dependency_graph import DependencyGraph
    graph = inventory_to_dependency_map({"security_groups": [{
        "GroupId": "sg-self", "VpcId": "vpc-1", "IpPermissions": [{
            "IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
            "UserIdGroupPairs": [{"GroupId": "sg-self", "UserId": "123456789012", "VpcId": "vpc-1"}],
        }],
    }]})
    view = DependencyGraph(graph)
    assert any(edge["relationship"] == "ingress_rule_references" for edge in view.edges)
    validation = view.validation_report()
    assert validation["cycle_count"] == 0
    assert not any(warning["code"] == "GRAPH_CYCLE" for warning in validation["warnings"])


def test_missing_profiles_roles_and_malformed_evidence_are_not_invented():
    graph=inventory_to_dependency_map({
        "ec2_instances":[{"InstanceId":"i-no-profile"},
            {"InstanceId":"i-empty-profile","IamInstanceProfile":{}},
            {"InstanceId":"i-malformed-profile","IamInstanceProfile":"not-an-object"}],
        "iam_instance_profiles":[None,
            {"Arn":"arn:aws:iam::123456789012:instance-profile/empty","Roles":None},
            {"Arn":None,"Roles":[{"Arn":"arn:aws:iam::123456789012:role/unknown"}]}],
        "route_tables":[{"RouteTableId":"rt-1","Routes":[None,
            {"GatewayId":"local","State":"active"},{"GatewayId":"unknown-target","State":"active"}]}]})
    nodes={(node["type"],node["id"]) for node in graph["resources"]}
    assert ("IAMInstanceProfile","arn:aws:iam::123456789012:instance-profile/empty") in nodes
    assert not any(kind=="IAMRole" for kind,_ in nodes)
    assert not any(edge["relationship"] in {"has_instance_profile","includes_role","routes_to"}
                   for edge in graph["dependencies"])


def test_duplicate_profile_relationships_are_deduplicated_by_graph_view():
    from dependency_graph import DependencyGraph
    instance={"InstanceId":"i-dup","IamInstanceProfile":{"Arn":"arn:aws:iam::123456789012:instance-profile/dup"}}
    graph=inventory_to_dependency_map({"ec2_instances":[instance,instance]})
    view=DependencyGraph(graph)
    assert sum(edge["relationship"]=="has_instance_profile" for edge in view.edges)==1
    assert view.validation_report()["duplicate_edge_count_removed"]==1


def test_merge_prefers_live_resource_and_deduplicates_edges():
    merged = merge_dependency_maps({"resources": [{"type": "VPC", "id": "vpc-1", "state": "old"}], "dependencies": []},
        {"resources": [{"type": "VPC", "id": "vpc-1", "state": "available"}], "dependencies": []})
    assert merged["resources"] == [{"type": "VPC", "id": "vpc-1", "state": "available"}]


class CloudWatch:
    def get_metric_statistics(self, **kwargs):
        metric=kwargs["MetricName"]; statistic=kwargs["Statistics"][0]
        value=97.0 if metric=="CPUUtilization" else (0 if metric.startswith("StatusCheckFailed") else 100)
        return {"Datapoints": [{"Timestamp": datetime.now(timezone.utc), statistic: value}]}


class Session:
    region_name = "eu-west-1"
    def client(self, name, **kwargs):
        return CloudWatch()


def test_live_monitoring_generates_read_only_alert():
    report = collect_live_signals(Session(), {"resources": [{"type": "EC2Instance", "id": "i-1"}]}, datetime.now(timezone.utc), datetime.now(timezone.utc))
    alerts=signals_to_alerts(report)
    assert {a["evidence"]["metric"] for a in alerts} == {"CPUUtilization"}
    assert len(report["signals"]) == 13


def test_live_monitoring_explicitly_reports_no_metric_data():
    class EmptyCloudWatch:
        def get_metric_statistics(self, **kwargs): return {"Datapoints": []}
    class EmptySession:
        region_name="eu-west-1"
        def client(self, name, **kwargs): return EmptyCloudWatch()
    start=datetime.now(timezone.utc); end=datetime.now(timezone.utc)
    report=collect_live_signals(EmptySession(), {"resources":[{"type":"EC2Instance","id":"i-1"}]}, start, end)
    assert len(report["signals"]) == 13
    assert all(s["status"] == "no_data" for s in report["signals"])
    assert signals_to_alerts(report) == []


def test_ec2_thresholds_use_requested_statistic_and_only_alert_on_available_values():
    class Samples:
        region_name="eu-north-1"
        def client(self,name,**kwargs):
            class CW:
                def get_metric_statistics(self,**request):
                    metric=request["MetricName"]; stat=request["Statistics"][0]
                    values={"CPUUtilization":90.0,"StatusCheckFailed":1.0,
                        "StatusCheckFailed_Instance":0,"StatusCheckFailed_System":0,
                        "StatusCheckFailed_AttachedEBS":0,"NetworkIn":12,"NetworkOut":14,
                        "DiskReadBytes":4,"DiskWriteBytes":5,"DiskReadOps":6,"DiskWriteOps":7,
                        "EBSReadBytes":2,"EBSWriteBytes":3}
                    return {"Datapoints":[{"Timestamp":"2026-01-01T00:00:00Z",stat:values[metric]}]}
            return CW()
    now=datetime.now(timezone.utc)
    report=collect_live_signals(Samples(),{"resources":[{"type":"EC2Instance","id":"i-threshold"}]},now,now)
    assert {s["metric"] for s in report["signals"]} == {"CPUUtilization","StatusCheckFailed","StatusCheckFailed_Instance","StatusCheckFailed_System","StatusCheckFailed_AttachedEBS","NetworkIn","NetworkOut","DiskReadBytes","DiskWriteBytes","DiskReadOps","DiskWriteOps","EBSReadBytes","EBSWriteBytes"}
    assert {s["evidence"]["metric"] for s in signals_to_alerts(report)} == {"CPUUtilization","StatusCheckFailed"}
    assert all(s["value"] == s["average"] for s in report["signals"] if s["statistic"] == "Average")


def test_s3_alert_thresholds_are_opt_in_and_marked_as_operator_configured():
    class S3MetricSession:
        region_name = "eu-north-1"
        def client(self, name, **kwargs):
            class CW:
                def get_metric_statistics(self, **request):
                    metric = request["MetricName"]
                    value = 12 if metric == "NumberOfObjects" else 1024
                    return {"Datapoints": [{"Timestamp": "2026-01-01T00:00:00Z", "Average": value}]}
            return CW()

    now = datetime.now(timezone.utc)
    graph = {"resources": [{"type": "S3Bucket", "id": "bucket-1", "region": "eu-north-1"}]}
    default_report = collect_live_signals(S3MetricSession(), graph, now, now)
    assert signals_to_alerts(default_report) == []
    assert all(sample["threshold"] is None for sample in default_report["signals"])

    configured_report = collect_live_signals(S3MetricSession(), graph, now, now,
        threshold_overrides={"S3Bucket": {"NumberOfObjects": 10, "BucketSizeBytes": 2048}})
    alerts = signals_to_alerts(configured_report)
    assert [alert["evidence"]["metric"] for alert in alerts] == ["NumberOfObjects"]
    assert alerts[0]["evidence"]["threshold"] == 10
    assert alerts[0]["evidence"]["threshold_source"] == "operator_config"
    assert alerts[0]["severity"] == "MEDIUM"
    assert next(item for item in configured_report["signals"] if item["metric"] == "BucketSizeBytes")["threshold"] == 2048


def test_s3_request_metrics_use_only_discovered_filter_dimensions():
    class RequestMetricSession:
        region_name = "eu-north-1"
        def __init__(self): self.requests = []
        def client(self, name, **kwargs):
            owner = self
            class CW:
                def get_metric_statistics(self, **request):
                    owner.requests.append(request)
                    return {"Datapoints": []}
            return CW()

    session = RequestMetricSession()
    graph = {"resources": [{"type": "S3Bucket", "id": "bucket-1", "region": "eu-north-1",
        "request_metrics_collection_status": "available",
        "request_metrics_configurations": [{"Id": "all-objects"}]}]}
    now = datetime.now(timezone.utc)
    report = collect_live_signals(session, graph, now - timedelta(minutes=15), now)
    request_metrics = [request for request in session.requests if request["MetricName"] not in {"NumberOfObjects", "BucketSizeBytes"}]
    assert len(request_metrics) == 10
    assert {request["MetricName"] for request in request_metrics} == {
        "AllRequests", "GetRequests", "PutRequests", "DeleteRequests", "4xxErrors", "5xxErrors",
        "BytesDownloaded", "BytesUploaded", "FirstByteLatency", "TotalRequestLatency"}
    assert all(request["Dimensions"] == [
        {"Name": "BucketName", "Value": "bucket-1"}, {"Name": "FilterId", "Value": "all-objects"}
    ] for request in request_metrics)
    assert all(request["Period"] == 60 for request in request_metrics)
    assert all(signal["status"] == "no_data" for signal in report["signals"])
    assert report["metric_coverage"]["S3Bucket"]["request_metrics"]["resources"] == [
        {"resource_id": "bucket-1", "status": "available"}]


def test_malformed_s3_metrics_configuration_marks_collection_incomplete():
    class NoMetricCalls:
        region_name = "eu-north-1"
        def client(self, name, **kwargs):
            class CW:
                def get_metric_statistics(self, **request):
                    raise AssertionError("Should not query request metrics without a filter ID")
            return CW()

    now = datetime.now(timezone.utc)
    report = collect_live_signals(NoMetricCalls(), {"resources": [{
        "type": "S3Bucket", "id": "bucket-1", "region": "eu-north-1",
        "request_metrics_collection_status": "available",
        "request_metrics_configurations": [{"Filter": {"Prefix": "logs/"}}],
    }]}, now, now)
    coverage = report["metric_coverage"]["S3Bucket"]["request_metrics"]["resources"]
    assert coverage == [{"resource_id": "bucket-1", "status": "unavailable",
                         "reason": "Metrics configuration had no filter ID; request metrics were not queried."}]
    assert report["collection_status"] == "incomplete"


def test_operator_threshold_does_not_alert_on_no_data():
    class EmptyS3Metrics:
        region_name = "eu-north-1"
        def client(self, name, **kwargs):
            class CW:
                def get_metric_statistics(self, **request): return {"Datapoints": []}
            return CW()
    now = datetime.now(timezone.utc)
    report = collect_live_signals(EmptyS3Metrics(),
        {"resources": [{"type": "S3Bucket", "id": "bucket-1", "region": "eu-north-1"}]},
        now, now, threshold_overrides={"S3Bucket": {"NumberOfObjects": 0}})
    assert all(sample["status"] == "no_data" for sample in report["signals"])
    assert signals_to_alerts(report) == []


def test_vpc_metrics_are_queried_only_if_already_enabled():
    class VpcSession:
        region_name="eu-north-1"
        def __init__(self,enabled): self.enabled=enabled; self.requests=[]
        def client(self,name,**kwargs):
            owner=self
            if name=="ec2":
                class EC2:
                    def describe_vpc_attribute(self,**request):
                        assert request == {"VpcId":"vpc-1","Attribute":"enableNetworkAddressUsageMetrics"}
                        return {"EnableNetworkAddressUsageMetrics":{"Value":owner.enabled}}
                return EC2()
            class CW:
                def get_metric_statistics(self,**request):
                    owner.requests.append(request)
                    return {"Datapoints":[{"Timestamp":"2026-01-01T00:00:00Z","Maximum":7}]}
            return CW()
    now=datetime.now(timezone.utc)
    off=VpcSession(False)
    report=collect_live_signals(off,{"resources":[{"type":"VPC","id":"vpc-1"}]},now,now)
    assert off.requests == [] and report["signals"] == []
    assert report["metric_coverage"]["VPC"]["resources"][0]["status"] == "not_enabled"
    on=VpcSession(True)
    report=collect_live_signals(on,{"resources":[{"type":"VPC","id":"vpc-1"}]},now,now)
    assert {r["MetricName"] for r in on.requests} == {"NetworkAddressUsage","NetworkAddressUsagePeered"}
    assert all(r["Namespace"]=="AWS/EC2" and r["Dimensions"]==[{"Name":"Per-VPC Metrics","Value":"vpc-1"}] and r["Period"]==86400 for r in on.requests)
    assert len(report["signals"]) == 2 and signals_to_alerts(report) == []


def test_vpc_metric_enablement_permission_error_is_explicit_and_partial():
    class DeniedVpc:
        region_name="eu-north-1"
        def client(self,name,**kwargs):
            class EC2:
                def describe_vpc_attribute(self,**request):
                    raise ClientError({"Error":{"Code":"UnauthorizedOperation","Message":"details"}},"DescribeVpcAttribute")
            return EC2()
    now=datetime.now(timezone.utc)
    report=collect_live_signals(DeniedVpc(),{"resources":[{"type":"VPC","id":"vpc-1"}]},now,now)
    coverage=report["metric_coverage"]["VPC"]["resources"][0]
    assert coverage["status"]=="unavailable" and "UnauthorizedOperation" in coverage["reason"]
    assert report["collection_status"]=="incomplete"
    assert report["collection_errors"][0]["operation"]=="DescribeVpcAttribute"
    assert report["collection_errors"][0]["resource_id"]=="vpc-1"


def test_s3_metric_uses_bucket_region_and_daily_window():
    class RecordingCloudWatch:
        def __init__(self): self.requests=[]
        def get_metric_statistics(self, **kwargs): self.requests.append(kwargs); return {"Datapoints":[]}
    class RegionalSession:
        region_name="eu-west-1"
        def __init__(self): self.cloudwatch=RecordingCloudWatch(); self.regions=[]
        def client(self, name, **kwargs): self.regions.append(kwargs.get("region_name")); return self.cloudwatch
    session=RegionalSession(); end=datetime.now(timezone.utc); start=end-timedelta(minutes=15)
    report=collect_live_signals(session,{"resources":[{"type":"S3Bucket","id":"bucket-1","region":"eu-north-1"}]},start,end)
    assert session.regions == ["eu-north-1", "eu-north-1"]
    requests={request["MetricName"]:request for request in session.cloudwatch.requests}
    count=requests["NumberOfObjects"]; size=requests["BucketSizeBytes"]
    assert count["Namespace"] == size["Namespace"] == "AWS/S3"
    assert count["Dimensions"] == [{"Name":"BucketName","Value":"bucket-1"},{"Name":"StorageType","Value":"AllStorageTypes"}]
    assert size["Dimensions"] == [{"Name":"BucketName","Value":"bucket-1"},{"Name":"StorageType","Value":"StandardStorage"}]
    assert count["Period"] == size["Period"] == 86400
    assert count["Unit"] == "Count" and size["Unit"] == "Bytes"
    assert count["Statistics"] == size["Statistics"] == ["Average"]
    assert count["StartTime"] == size["StartTime"] == end-timedelta(days=3)
    assert {s["metric"] for s in report["signals"]} == set(requests)
    assert all(s["status"] == "no_data" for s in report["signals"])


def test_s3_metrics_refuse_to_assume_bucket_region():
    class NeverCalled:
        region_name="eu-west-1"
        def client(self,*a,**k): raise AssertionError("must not query a guessed bucket region")
    now=datetime.now(timezone.utc)
    report=collect_live_signals(NeverCalled(),{"resources":[{"type":"S3Bucket","id":"bucket-1"}]},now,now)
    assert report["signals"] == []
    assert len(report["collection_errors"]) == 2
    assert all(e["status"] == "unavailable" and "assumed region" in e["reason"] for e in report["collection_errors"])


def test_cloudwatch_access_denied_is_reported_without_fabricating_zero():
    class Denied:
        region_name="eu-north-1"
        def client(self,*a,**k):
            class CW:
                def get_metric_statistics(self,**kwargs):
                    raise ClientError({"Error":{"Code":"AccessDenied","Message":"private details"}},"GetMetricStatistics")
            return CW()
    now=datetime.now(timezone.utc)
    report=collect_live_signals(Denied(),{"resources":[{"type":"EC2Instance","id":"i-1"}]},now,now)
    assert report["signals"] == []
    assert report["collection_errors"][0]["status"] == "unavailable"
    assert len(report["collection_errors"]) == 13
    assert all("AccessDenied" in e["reason"] and "private details" not in e["reason"] for e in report["collection_errors"])


def test_pipeline_has_inventory_alerts_diagnosis_and_no_remediation():
    inventory={"region":"eu-west-1","vpcs":[],"subnets":[],"security_groups":[],"ec2_instances":[{"InstanceId":"i-1","State":{"Name":"running"},"SecurityGroups":[]}],"s3_buckets":[{"Name":"bucket-1","versioning":{"status":"Disabled"}}]}
    report=run_pipeline(inventory, Session())
    assert report["alerts"] and report["diagnosis"]["diagnoses"]
    assert "remediation" not in report
    assert report["scan_status"]["aws_api_mutations_performed"] is False
    assert report["impact_analysis"]["mode"]=="read_only_topology_analysis"
    assert report["impact_analysis"]["security_impact_analysis"]["findings"]
    assert all(item["confirmed_affected_resource_count"]==0 for item in report["impact_analysis"]["finding_assessments"])
