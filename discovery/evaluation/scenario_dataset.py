"""Deterministic synthetic scenarios with explicit CloudBlast ground truth.

These fixtures exercise the existing detectors; they do not represent live AWS
resources and must not be used as evidence of production detection accuracy.
"""

from copy import deepcopy


def _scenario(scenario_id, category, dependency_map, expected_codes,
              expected_root_resource_id=None, expected_impact_resource_ids=None):
    root = next((resource for resource in dependency_map.get("resources", [])
                 if resource.get("id") == expected_root_resource_id), None)
    scenario_type = ("security" if category == "security" else
                     "resource_failure" if category == "ec2" else
                     "configuration_change" if category != "control" else "healthy_control")
    item = {
        "scenario_id": scenario_id,
        "category": category,
        "scenario_type": scenario_type,
        "event_type": sorted(expected_codes)[0] if expected_codes else "healthy_control",
        "target_resource": ({"resource_type": root.get("type"), "resource_id": expected_root_resource_id}
                            if root else None),
        "evidence": {"synthetic": True, "expected_finding_codes": sorted(expected_codes)},
        "assumptions": ["Offline fixture only; not an AWS observation or induced live event."],
        "expected_impact_category": category,
        "synthetic": True,
        "dependency_map": dependency_map,
        "expected_finding_codes": sorted(expected_codes),
        "expected_root_resource_id": expected_root_resource_id,
    }
    if expected_impact_resource_ids is not None:
        item["expected_impact_resource_ids"] = sorted(expected_impact_resource_ids)
    return item


def _map(*resources, dependencies=None):
    return {"resources": list(resources), "dependencies": list(dependencies or [])}


def _resource(resource_id, resource_type, **fields):
    return {"id": resource_id, "type": resource_type, **fields}


def build_scenario_dataset():
    """Return a fresh copy of the 20-code detector coverage dataset + control."""
    scenarios = []

    # Network (3)
    rt = _resource("rt-blackhole", "RouteTable", is_main=True,
                   routes=[
                       {"state": "blackhole", "destination": "10.20.0.0/16", "target": "igw-deleted"},
                       {"state": "active", "destination": "0.0.0.0/0", "target": "igw-valid"},
                   ],
                   associations=["subnet-associated"])
    subnet = _resource("subnet-associated", "Subnet")
    scenarios.append(_scenario("NET-01-BLACKHOLE-ROUTE", "network",
        _map(rt, subnet, dependencies=[{"source": "rt-blackhole", "source_type": "RouteTable", "target": "subnet-associated", "target_type": "Subnet", "relationship": "associated_with"}]),
        {"BLACKHOLE_ROUTE"}, "rt-blackhole", {"subnet-associated"}))

    scenarios.append(_scenario("NET-02-NO-EFFECTIVE-ROUTE-TABLE", "network",
        _map(_resource("subnet-no-rt", "Subnet")),
        {"NO_EFFECTIVE_ROUTE_TABLE"}, "subnet-no-rt"))

    scenarios.append(_scenario("NET-03-NO-INTERNET-DEFAULT-ROUTE", "network",
        _map(_resource("subnet-private", "Subnet"),
             _resource("rt-private", "RouteTable", is_main=True, associations=[], routes=[])),
        {"NO_ACTIVE_INTERNET_DEFAULT_ROUTE"}, "subnet-private"))

    scenarios.append(_scenario("NET-04-SUBNET-NO-AVAILABLE-IPV4", "network",
        _map(_resource("subnet-ipv4-full", "Subnet", cidr="10.0.4.0/24",
                       available_ipv4_addresses=0),
             _resource("rt-ipv4-full", "RouteTable", is_main=True, associations=[],
                       routes=[{"state": "active", "destination": "0.0.0.0/0", "target": "igw-ipv4-full"}]),
             _resource("igw-ipv4-full", "InternetGateway")),
        {"SUBNET_NO_AVAILABLE_IPV4_ADDRESSES"}, "subnet-ipv4-full"))

    # Security (4)
    def sg(sid, rule):
        return _map(_resource(sid, "SecurityGroup", inbound_rules=[rule]))
    world = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    scenarios.append(_scenario("SEC-01-WORLD-OPEN-ALL", "security",
        sg("sg-world-all", world), {"WORLD_OPEN_ALL_TRAFFIC"}, "sg-world-all"))
    ssh = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    scenarios.append(_scenario("SEC-02-PUBLIC-SSH", "security",
        sg("sg-ssh", ssh), {"PUBLIC_SSH_ACCESS"}, "sg-ssh"))
    rdp = {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
    scenarios.append(_scenario("SEC-03-PUBLIC-RDP", "security",
        sg("sg-rdp", rdp), {"PUBLIC_RDP_ACCESS"}, "sg-rdp"))
    web = {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    scenarios.append(_scenario("SEC-04-PUBLIC-INBOUND-PORT", "security",
        sg("sg-web", web), {"PUBLIC_INBOUND_PORT"}, "sg-web"))

    # EC2 (7)
    ec2_cases = [
        ("EC2-01-STOPPED", "stopped", {}, "INSTANCE_STOPPED"),
        ("EC2-02-TRANSITIONING", "pending", {}, "INSTANCE_TRANSITIONING"),
        ("EC2-03-SYSTEM-FAILED", "running", {"system_status": "impaired", "instance_status": "ok"}, "SYSTEM_STATUS_FAILED"),
        ("EC2-04-SYSTEM-UNAVAILABLE", "running", {"system_status": "not_available", "instance_status": "ok"}, "SYSTEM_STATUS_UNAVAILABLE"),
        ("EC2-05-INSTANCE-FAILED", "running", {"system_status": "ok", "instance_status": "impaired"}, "INSTANCE_STATUS_FAILED"),
        ("EC2-06-INSTANCE-UNAVAILABLE", "running", {"system_status": "ok", "instance_status": "not_available"}, "INSTANCE_STATUS_UNAVAILABLE"),
        ("EC2-07-UNKNOWN-STATE", "mystery", {}, "UNKNOWN_INSTANCE_STATE"),
    ]
    for sid, state, extra, code in ec2_cases:
        rid = "i-" + sid.lower().replace("ec2-", "").replace("-", "")
        instance = _resource(rid, "EC2Instance", state=state, **extra)
        scenarios.append(_scenario(sid, "ec2", _map(instance), {code}, rid))

    # S3 (6)
    s3_cases = [
        ("S3-01-PUBLIC-POLICY", "PUBLIC_BUCKET_POLICY", {"policy_status": {"IsPublic": True}}),
        ("S3-02-PUBLIC-ACL", "PUBLIC_BUCKET_ACL", {"acl": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]}),
        ("S3-03-PAB-MISSING", "PUBLIC_ACCESS_BLOCK_MISSING", {"public_access_block": {"status": "missing"}}),
        ("S3-04-PAB-DISABLED", "PUBLIC_ACCESS_BLOCK_DISABLED", {"public_access_block": {"BlockPublicAcls": False, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}),
        ("S3-05-ENCRYPTION-MISSING", "DEFAULT_ENCRYPTION_MISSING", {"encryption": {"status": "missing"}}),
        ("S3-06-VERSIONING-DISABLED", "VERSIONING_DISABLED", {"versioning": {"status": "Disabled"}}),
    ]
    for sid, code, fields in s3_cases:
        rid = "bucket-" + sid.lower().replace("s3-", "")
        scenarios.append(_scenario(sid, "s3", _map(_resource(rid, "S3Bucket", **fields)), {code}, rid))

    # Negative control: healthy/neutral resources must not generate findings.
    healthy = _map(
        _resource("subnet-healthy", "Subnet"),
        _resource("rt-healthy", "RouteTable", is_main=True, associations=[],
                  routes=[{"state": "active", "destination": "0.0.0.0/0", "target": "igw-healthy"}]),
        _resource("sg-healthy", "SecurityGroup", inbound_rules=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]),
        _resource("i-healthy", "EC2Instance", state="running", system_status="ok", instance_status="ok"),
        _resource("bucket-healthy", "S3Bucket", policy_status={"IsPublic": False}, acl=[],
                  public_access_block={"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                       "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                  encryption={"status": "configured"}, versioning={"status": "Enabled"})
    )
    scenarios.append(_scenario("CONTROL-01-HEALTHY-RESOURCES", "control", healthy, set()))

    return deepcopy(scenarios)
