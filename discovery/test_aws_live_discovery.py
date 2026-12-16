from aws_live_discovery import build_scope_coverage, collect_inventory, create_session, safe_error_message
from botocore.exceptions import ClientError


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return iter(self.pages)


class FakeClient:
    def __init__(self, pages=None, identity=None, buckets=None):
        self.pages = pages or {}
        self.identity = identity or {}
        self.buckets = buckets or []
        self.calls = []
        self.metric_pages = {None: {"IsTruncated": False, "MetricsConfigurationList": []}}

    def get_paginator(self, operation):
        self.calls.append(operation)
        return FakePaginator(self.pages.get(operation, [{}]))

    def get_caller_identity(self):
        return self.identity

    def list_buckets(self):
        return {"Buckets": self.buckets}

    def get_bucket_versioning(self, Bucket): return {"Status": "Enabled"}
    def get_bucket_policy_status(self, Bucket): return {"PolicyStatus": {"IsPublic": False}}
    def get_bucket_acl(self, Bucket): return {"Grants": []}
    def get_public_access_block(self, Bucket): return {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}
    def get_bucket_encryption(self, Bucket): return {"ServerSideEncryptionConfiguration": {"Rules": []}}
    def get_bucket_location(self, Bucket): return {"LocationConstraint": "eu-north-1"}
    def get_bucket_notification_configuration(self, Bucket): return {}
    def list_bucket_metrics_configurations(self, Bucket, ContinuationToken=None):
        self.calls.append(("list_bucket_metrics_configurations", Bucket, ContinuationToken))
        return self.metric_pages[ContinuationToken]
    def get_instance_profile(self, InstanceProfileName):
        return {"InstanceProfile": {"Arn": f"arn:aws:iam::123456789012:instance-profile/{InstanceProfileName}",
            "InstanceProfileName": InstanceProfileName, "Roles": [{"Arn": "arn:aws:iam::123456789012:role/app", "RoleName": "app"}]}}
    def describe_target_health(self, **kwargs): return {"TargetHealthDescriptions": []}
    def describe_configuration_recorder_status(self): return {"ConfigurationRecordersStatus": []}


class FakeSession:
    region_name = "eu-north-1"

    def __init__(self):
        self.ec2 = FakeClient({
            "describe_vpcs": [{"Vpcs": [{"VpcId": "vpc-1"}]}],
            "describe_subnets": [{"Subnets": [{"SubnetId": "subnet-1"}]}],
            "describe_route_tables": [{"RouteTables": []}],
            "describe_security_groups": [{"SecurityGroups": []}],
            "describe_security_group_rules": [{"SecurityGroupRules": []}],
            "describe_network_interfaces": [{"NetworkInterfaces": []}],
            "describe_instances": [{"Reservations": [{"Instances": [{"InstanceId": "i-1"}]}]}],
            "describe_instance_status": [{"InstanceStatuses": [{"InstanceId":"i-1", "SystemStatus":{"Status":"ok"}, "InstanceStatus":{"Status":"ok"}}]}],
        })
        self.sts = FakeClient(identity={"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/test"})
        self.s3 = FakeClient(buckets=[{"Name": "bucket-1"}])
        self.iam = FakeClient()
        self.lambda_client = FakeClient()
        self.elbv2 = FakeClient()
        self.config = FakeClient()
        self.cloudtrail = FakeClient()

    def client(self, name, **kwargs):
        return {"ec2": self.ec2, "sts": self.sts, "s3": self.s3, "iam": self.iam,
                "lambda": self.lambda_client, "elbv2": self.elbv2,
                "config": self.config, "cloudtrail": self.cloudtrail}[name]


def test_inventory_is_read_only_and_collects_expected_resource_types():
    report = collect_inventory(FakeSession())
    assert report["mode"] == "read_only"
    assert report["aws_api_mutations_performed"] is False
    assert report["vpcs"][0]["VpcId"] == "vpc-1"
    assert report["subnets"][0]["SubnetId"] == "subnet-1"
    assert report["ec2_instances"][0]["InstanceId"] == "i-1"
    assert report["s3_buckets"][0]["Name"] == "bucket-1"
    assert report["s3_buckets"][0]["versioning"]["status"] == "Enabled"
    assert report["s3_buckets"][0]["bucket_region"] == "eu-north-1"
    assert report["s3_buckets"][0]["bucket_region"] == "eu-north-1"
    assert report["s3_buckets"][0]["policy_status"]["IsPublic"] is False
    assert report["ec2_instances"][0]["CloudBlastStatusChecks"]["system_status"] == "ok"
    assert report["collection_status"] == "complete"


def test_empty_inventory_is_successful_not_a_failed_scan():
    session = FakeSession()
    session.ec2.pages["describe_vpcs"] = [{"Vpcs": []}]
    session.s3.buckets = []
    report = collect_inventory(session)
    assert report["vpcs"] == []
    assert report["collection_status"] == "complete"
    assert report["operation_status"]["DescribeSubnets"] == "succeeded_empty_scope"
    assert report["operation_status"]["GetBucketLocation"] == "succeeded_empty_scope"


def test_ec2_and_eni_empty_results_are_successfully_collected():
    session=FakeSession()
    session.ec2.pages["describe_instances"]=[{"Reservations":[]}]
    session.ec2.pages["describe_network_interfaces"]=[{"NetworkInterfaces":[]}]
    report=collect_inventory(session)
    assert report["ec2_instances"] == [] and report["network_interfaces"] == []
    assert report["operation_status"]["DescribeInstances"] == "succeeded"
    assert report["operation_status"]["DescribeNetworkInterfaces"] == "succeeded"
    assert report["collection_status"] == "complete"


def test_failed_collection_is_marked_incomplete_without_discarding_scan():
    class BrokenPaginator:
        def paginate(self, **kwargs): raise RuntimeError("details must not leak")
    class BrokenEC2(FakeClient):
        def get_paginator(self, operation):
            if operation == "describe_vpcs": return BrokenPaginator()
            return super().get_paginator(operation)
    session = FakeSession(); session.ec2 = BrokenEC2(session.ec2.pages)
    report = collect_inventory(session)
    assert report["collection_status"] == "incomplete"
    assert report["vpcs"] == []
    assert report["collection_errors"][0]["operation"] == "DescribeVpcs"
    assert "details must not leak" not in report["collection_errors"][0]["reason"]
    assert report["operation_status"]["DescribeSubnets"] == "not_attempted_due_to_parent_failure"


def test_inventory_can_be_restricted_to_vpc_ids():
    session = FakeSession()
    report = collect_inventory(session, vpc_ids=["vpc-1"])
    assert report["vpcs"]
    assert "describe_vpcs" in session.ec2.calls


def test_iam_instance_profile_role_membership_is_opt_in_read_only_collection():
    session=FakeSession()
    session.ec2.pages["describe_instances"]=[{"Reservations":[{"Instances":[
        {"InstanceId":"i-profile", "IamInstanceProfile":{"Arn":"arn:aws:iam::123456789012:instance-profile/app"}}]}]}]
    default=collect_inventory(session)
    assert default["iam_instance_profiles"] == []
    report=collect_inventory(session, include_iam_instance_profiles=True)
    assert report["iam_instance_profiles"][0]["Roles"][0]["RoleName"] == "app"
    assert report["aws_api_mutations_performed"] is False


def test_iam_instance_profile_permission_failure_is_reported_as_missing_evidence():
    class DeniedIAM(FakeClient):
        def get_instance_profile(self, InstanceProfileName):
            raise RuntimeError("IAM profile evidence unavailable")
    session=FakeSession()
    session.ec2.pages["describe_instances"]=[{"Reservations":[{"Instances":[
        {"InstanceId":"i-profile", "IamInstanceProfile":{"Arn":"arn:aws:iam::123456789012:instance-profile/app"}}]}]}]
    session.iam=DeniedIAM()
    report=collect_inventory(session, include_iam_instance_profiles=True)
    assert report["iam_instance_profiles"] == []
    assert report["operation_status"]["GetInstanceProfile:app"] == "failed"
    assert any(error["operation"]=="GetInstanceProfile:app" for error in report["collection_errors"])


def test_s3_request_metric_configurations_are_opt_in_and_paginated_read_only():
    session = FakeSession()
    session.s3.metric_pages = {
        None: {"IsTruncated": True, "NextContinuationToken": "next",
               "MetricsConfigurationList": [{"Id": "all-objects"}]},
        "next": {"IsTruncated": False, "MetricsConfigurationList": [{"Id": "prefix-a"}]},
    }
    default = collect_inventory(session)
    assert default["s3_buckets"][0]["request_metrics_collection_status"] == "not_requested"
    assert not any(isinstance(call, tuple) and call[0] == "list_bucket_metrics_configurations" for call in session.s3.calls)

    report = collect_inventory(session, include_s3_request_metrics=True)
    bucket = report["s3_buckets"][0]
    assert bucket["bucket_region"] == "eu-north-1"
    assert bucket["request_metrics_collection_status"] == "available"
    assert [item["Id"] for item in bucket["request_metrics_configurations"]] == ["all-objects", "prefix-a"]
    assert session.s3.calls[-2:] == [
        ("list_bucket_metrics_configurations", "bucket-1", None),
        ("list_bucket_metrics_configurations", "bucket-1", "next"),
    ]
    assert report["aws_api_mutations_performed"] is False


def test_s3_request_metric_permission_failure_is_reported_without_claiming_unavailable_metrics_are_zero():
    class DeniedMetricsClient(FakeClient):
        def list_bucket_metrics_configurations(self, Bucket, ContinuationToken=None):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "private detail"}},
                              "ListBucketMetricsConfigurations")
    session = FakeSession()
    session.s3 = DeniedMetricsClient(buckets=[{"Name": "bucket-1"}])
    report = collect_inventory(session, include_s3_request_metrics=True)
    bucket = report["s3_buckets"][0]
    assert bucket["request_metrics_collection_status"] == "unavailable"
    assert report["collection_status"] == "incomplete"
    error = next(item for item in report["collection_errors"]
                 if item["operation"] == "ListBucketMetricsConfigurations")
    assert "AccessDenied" in error["reason"] and "private detail" not in error["reason"]


def test_proposed_services_iam_and_audit_reads_are_opt_in_and_report_empty_scope():
    session = FakeSession()
    default = collect_inventory(session)
    assert default["ebs_volumes"] == [] and default["lambda_functions"] == []
    assert default["load_balancers"] == [] and default["iam_users"] == []
    assert default["audit_evidence"]["config_status"] == "not_requested"
    report = collect_inventory(session, include_research_extensions=True,
        include_iam_inventory=True, include_audit_evidence=True)
    assert report["ebs_volumes"] == [] and report["lambda_functions"] == []
    assert report["load_balancers"] == [] and report["iam_users"] == []
    assert report["audit_evidence"]["config_status"] == "not_recording"
    for operation in ("DescribeVolumes", "ListFunctions", "ListEventSourceMappings",
                      "DescribeLoadBalancers", "ListUsers", "DescribeConfigurationRecorderStatus", "LookupEvents"):
        assert report["operation_status"][operation] == "succeeded"
    assert report["collection_status"] == "complete"


def test_safe_error_does_not_echo_exception_details():
    class SecretError(Exception):
        pass
    assert "credential-value" not in safe_error_message(SecretError("credential-value"))


def test_scope_coverage_keeps_region_failure_visible_when_another_region_succeeds():
    coverage = build_scope_coverage([
        {"inventory": {"operation_status": {"DescribeVpcs": "succeeded",
            "DescribeVolumes": "succeeded"}, "collection_errors": []}},
        {"inventory": {"operation_status": {"DescribeVpcs": "succeeded",
            "DescribeVolumes": "failed"}, "collection_errors": [
                {"operation": "DescribeVolumes", "reason": "AccessDenied"}]}}
    ], include_research_extensions=True)
    assert coverage["core_inventory"]["status"] == "complete"
    assert coverage["service_extensions"]["status"] == "incomplete"
    assert coverage["service_extensions"]["error_count"] == 1
    assert coverage["iam_inventory"]["status"] == "not_requested"


def test_scope_coverage_distinguishes_empty_success_from_denied_read():
    empty = build_scope_coverage([{"inventory": {"operation_status": {
        "DescribeVolumes": "succeeded_empty_scope"}, "collection_errors": []}}])
    denied = build_scope_coverage([{"inventory": {"operation_status": {
        "DescribeVolumes": "failed"}, "collection_errors": []}}])
    assert empty["service_extensions"]["status"] == "complete"
    assert denied["service_extensions"]["status"] == "incomplete"


def test_scope_coverage_marks_region_scan_failure_incomplete():
    coverage = build_scope_coverage([], account_errors=[{"region":"eu-north-1",
        "operation":"RegionScan", "status":"unavailable"}], include_research_extensions=True)
    assert coverage["core_inventory"]["status"] == "incomplete"
    assert coverage["service_extensions"]["status"] == "incomplete"
