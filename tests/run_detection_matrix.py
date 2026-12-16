from collections import Counter

from detection.detection_engine import run_detection

def node(kind, **fields):
    return dict(type=kind, id=kind + "-fixture", **fields)

def ingress(protocol, port, cidr, ipv6=False):
    key, attribute = ("Ipv6Ranges", "CidrIpv6") if ipv6 else ("IpRanges", "CidrIp")
    return node("SecurityGroup", inbound_rules=[
        {"IpProtocol": protocol, "FromPort": port, "ToPort": port, key: [{attribute: cidr}]}
    ])

subnet = node("Subnet", vpc_id="vpc-fixture")
route = node("RouteTable", vpc_id="vpc-fixture", is_main=True, routes=[
    dict(destination="0.0.0.0/0", target="igw-fixture", state="active")
])
cases = []

def case(label, resources, *expected, **options):
    cases.append((label, resources, expected, options))

case("Blackhole route", [node("RouteTable", routes=[dict(state="blackhole")])], "BLACKHOLE_ROUTE/HIGH")
case("Only a different VPC has a main table", [subnet, dict(route, vpc_id="vpc-other")], "NO_EFFECTIVE_ROUTE_TABLE/HIGH")
case("Subnet has zero free IPv4 addresses", [dict(subnet, available_ipv4_addresses=0), route], "SUBNET_NO_AVAILABLE_IPV4_ADDRESSES/MEDIUM")
case("Internet expected but main table has no default route", [subnet, dict(route, routes=[])], "NO_ACTIVE_INTERNET_DEFAULT_ROUTE/MEDIUM", expected_internet_subnet_ids=[subnet["id"]])
case("World-open inbound all protocols", [ingress("-1", None, "0.0.0.0/0")], "WORLD_OPEN_ALL_TRAFFIC/CRITICAL")
case("World-open IPv6 TCP RDP", [ingress("tcp", 3389, "::/0", True)], "PUBLIC_RDP_ACCESS/HIGH")
case("World-open UDP 3389", [ingress("udp", 3389, "0.0.0.0/0")], "PUBLIC_INBOUND_PORT/MEDIUM")
case("EC2 pending", [node("EC2Instance", state="pending")], "INSTANCE_TRANSITIONING/INFO")
case("EC2 unknown state", [node("EC2Instance")], "UNKNOWN_INSTANCE_STATE/INFO")
case("EC2 impaired system check", [node("EC2Instance", state="running", system_status="impaired", instance_status="ok")], "SYSTEM_STATUS_FAILED/CRITICAL")
case("EC2 impaired instance check", [node("EC2Instance", state="running", system_status="ok", instance_status="impaired")], "INSTANCE_STATUS_FAILED/HIGH")
case("EC2 unavailable system check", [node("EC2Instance", state="running", system_status="not_available", instance_status="ok")], "SYSTEM_STATUS_UNAVAILABLE/INFO")
case("EC2 unavailable instance check", [node("EC2Instance", state="running", system_status="ok", instance_status="not_available")], "INSTANCE_STATUS_UNAVAILABLE/INFO")
case("S3 policy reported public", [node("S3Bucket", policy_status={"IsPublic": True})], "PUBLIC_BUCKET_POLICY/CRITICAL")
case("S3 ACL grants public read", [node("S3Bucket", acl=[{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}])], "PUBLIC_BUCKET_ACL/HIGH")
case("S3 bucket-level public access block missing", [node("S3Bucket", public_access_block={"status": "missing"})], "PUBLIC_ACCESS_BLOCK_MISSING/MEDIUM")
case("S3 bucket-level public access setting disabled", [node("S3Bucket", public_access_block={"BlockPublicAcls": False})], "PUBLIC_ACCESS_BLOCK_DISABLED/MEDIUM")
case("S3 missing default-encryption evidence", [node("S3Bucket", encryption={"status": "missing"})], "DEFAULT_ENCRYPTION_MISSING/MEDIUM")
case("Lambda function failed", [node("LambdaFunction", state="Failed")], "LAMBDA_FUNCTION_FAILED_STATE/MEDIUM")
case("Lambda update failed while function active", [node("LambdaFunction", state="Active", last_update_status="Failed")], "LAMBDA_FUNCTION_FAILED_STATE/MEDIUM")
case("Control: active default route, IPv4 count unknown", [subnet, route])
case("Control: restricted SSH CIDR", [ingress("tcp", 22, "10.0.0.0/8")])
case("Control: running EC2, both checks OK", [node("EC2Instance", state="running", system_status="ok", instance_status="ok")])
case("Control: S3 public access data unavailable", [node("S3Bucket", public_access_block={"status": "unavailable"}, encryption={"status": "unavailable"})])
case("Control: Lambda active, successful update", [node("LambdaFunction", state="Active", last_update_status="Successful")])

def formatted(items):
    return ", ".join("`" + item + "`" for item in items) or "No findings"

print("| ID | Scenario | Expected | Actual | Result |")
print("|---|---|---|---|---|")
counts = Counter()
for index, (label, resources, expected, options) in enumerate(cases, 1):
    expected_rows = [f"{item} @ {resources[0]['id']}" for item in expected]
    report = run_detection({"resources": resources, "dependencies": []}, **options)
    actual = [f"{f['code']}/{f['severity']} @ {f['resource_id']}" for f in report["findings"]]
    result = "Pass" if Counter(actual) == Counter(expected_rows) else "Fail"
    counts[result] += 1
    print(f"| DET-{index:02} | {label} | {formatted(expected_rows)} | {formatted(actual)} | {result} |")
print(f"\n**Result: {counts['Pass']}/{len(cases)} passed, {counts['Fail']} failed.**")
