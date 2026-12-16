"""Controlled offline scenarios for end-to-end CloudBlast integration tests."""

def build_integration_scenarios():
    healthy_bucket = {
        "type": "S3Bucket", "id": "bucket-healthy",
        "policy_status": {"IsPublic": False}, "acl": [],
        "public_access_block": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True
        },
        "encryption": {"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}
        }]},
        "versioning": {"status": "Enabled"}
    }
    return [
        {
            "scenario_id": "E2E-S3-VERSIONING",
            "description": "A bucket with versioning disabled produces a finding and supported recovery proposal.",
            "dependency_map": {
                "resources": [{
                    "type": "S3Bucket", "id": "bucket-versioning",
                    "versioning": {"status": "Disabled"},
                    "encryption": {"status": "configured"},
                    "policy_status": {"IsPublic": False}, "acl": [],
                    "public_access_block": {
                        "BlockPublicAcls": True, "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True, "RestrictPublicBuckets": True
                    }
                }],
                "dependencies": []
            },
            "expected_codes": ["VERSIONING_DISABLED"],
            "expected_decision_codes": ["VERSIONING_DISABLED"]
        },
        {
            "scenario_id": "E2E-PUBLIC-SSH",
            "description": "A security group with public SSH ingress is detected and routed to an approval-gated proposal.",
            "dependency_map": {
                "resources": [{
                    "type": "SecurityGroup", "id": "sg-public-ssh",
                    "inbound_rules": [{
                        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "Ipv6Ranges": []
                    }],
                    "outbound_rules": []
                }],
                "dependencies": []
            },
            "expected_codes": ["PUBLIC_SSH_ACCESS"],
            "expected_decision_codes": ["PUBLIC_SSH_ACCESS"]
        },
        {
            "scenario_id": "E2E-MIXED-FINDINGS",
            "description": "Independent S3 and security-group findings retain their identities through diagnosis and recovery.",
            "dependency_map": {
                "resources": [
                    {
                        "type": "S3Bucket", "id": "bucket-mixed",
                        "versioning": {"status": "Disabled"},
                        "policy_status": {"IsPublic": False}, "acl": [],
                        "public_access_block": {
                            "BlockPublicAcls": True, "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True, "RestrictPublicBuckets": True
                        }
                    },
                    {
                        "type": "SecurityGroup", "id": "sg-mixed",
                        "inbound_rules": [{
                            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            "Ipv6Ranges": []
                        }],
                        "outbound_rules": []
                    }
                ],
                "dependencies": []
            },
            "expected_codes": ["PUBLIC_SSH_ACCESS", "VERSIONING_DISABLED"],
            "expected_decision_codes": ["PUBLIC_SSH_ACCESS", "VERSIONING_DISABLED"]
        },
        {
            "scenario_id": "E2E-HEALTHY-CONTROL",
            "description": "A healthy bucket produces no findings, diagnoses or recovery decisions.",
            "dependency_map": {
                "resources": [healthy_bucket],
                "dependencies": []
            },
            "expected_codes": [],
            "expected_decision_codes": []
        }
    ]


def build_scalability_map(resource_count):
    """Build a deterministic synthetic chain of S3 resources."""
    if not isinstance(resource_count, int) or resource_count < 1:
        raise ValueError("resource_count must be a positive integer.")
    resources = [
        {
            "type": "S3Bucket",
            "id": f"bench-bucket-{index:05d}",
            "versioning": {"status": "Disabled"},
            "policy_status": {"IsPublic": False},
            "acl": [],
            "public_access_block": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True
            }
        }
        for index in range(resource_count)
    ]
    dependencies = [
        {
            "source": resources[index]["id"],
            "source_type": "S3Bucket",
            "target": resources[index + 1]["id"],
            "target_type": "S3Bucket",
            "relationship": "depends_on"
        }
        for index in range(resource_count - 1)
    ]
    return {"resources": resources, "dependencies": dependencies}
