
"""Read-only S3 bucket security detection."""


def _finding(bucket, code, severity, title, description,
             evidence, recommendation):
    return {
        "finding_id": f"S3-{code}-{bucket['id']}",
        "category": "security",
        "code": code,
        "severity": severity,
        "resource_id": bucket["id"],
        "resource_type": "S3Bucket",
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation
    }


def _public_acl_grants(grants):
    public_uris = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
    }

    public = []
    for grant in grants or []:
        grantee = grant.get("Grantee", {})
        if grantee.get("URI") in public_uris:
            public.append({"grantee_uri": grantee["URI"], "permission": grant.get("Permission")})
    return public


def detect_s3_issues(dependency_map):
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    resources = dependency_map.get("resources")

    if not isinstance(resources, list):
        raise ValueError("Dependency map must contain a resources list.")

    findings = []

    for bucket in resources:
        if bucket.get("type") != "S3Bucket":
            continue

        bucket_id = bucket["id"]

        # Public bucket policy
        policy_status = bucket.get("policy_status")

        if (
            isinstance(policy_status, dict)
            and policy_status.get("IsPublic") is True
        ):
            findings.append(_finding(
                bucket, "PUBLIC_BUCKET_POLICY", "CRITICAL",
                "S3 bucket policy permits public access",
                "AWS reports that the bucket policy grants public access.",
                {"policy_status": policy_status},
                "Review the bucket policy and remove unintended public "
                "access. Verify application requirements first."
            ))

        # Public ACL
        acl = bucket.get("acl")

        public_grants = _public_acl_grants(acl) if acl is not None else []
        if public_grants:
            findings.append(_finding(
                bucket, "PUBLIC_BUCKET_ACL", "HIGH",
                "S3 bucket ACL grants public access",
                "The bucket ACL includes a public or authenticated-users "
                "grantee.",
                {"public_grants": public_grants},
                "Review the bucket ACL and remove unintended public grants."
            ))

        # Public access block
        public_block = bucket.get("public_access_block")

        if isinstance(public_block, dict):
            if public_block.get("status") == "missing":
                findings.append(_finding(
                    bucket, "PUBLIC_ACCESS_BLOCK_MISSING", "MEDIUM",
                    "S3 public access block is not configured",
                    "No bucket-level public access block configuration "
                    "was discovered.",
                    {"configuration": "missing"},
                    "Review account-level and bucket-level public access "
                    "controls and enable appropriate protections."
                ))
            elif "status" not in public_block:
                disabled = [
                    key for key in (
                        "BlockPublicAcls",
                        "IgnorePublicAcls",
                        "BlockPublicPolicy",
                        "RestrictPublicBuckets"
                    )
                    if public_block.get(key) is False
                ]

                if disabled:
                    findings.append(_finding(
                        bucket, "PUBLIC_ACCESS_BLOCK_DISABLED", "MEDIUM",
                        "One or more S3 public access protections are disabled",
                        "The bucket public access block configuration "
                        "contains disabled protections.",
                        {"disabled_settings": disabled},
                        "Review each setting and enable protections "
                        "consistent with the bucket's intended access."
                    ))

        # Encryption
        encryption = bucket.get("encryption")

        if (
            isinstance(encryption, dict)
            and encryption.get("status") == "missing"
        ):
            findings.append(_finding(
                bucket, "DEFAULT_ENCRYPTION_MISSING", "MEDIUM",
                "S3 default encryption was not discovered",
                "The bucket has no default server-side encryption "
                "configuration.",
                {"encryption": "missing"},
                "Configure default server-side encryption according "
                "to the project's security requirements."
            ))

        # Versioning
        versioning = bucket.get("versioning")

        versioning_status = versioning.get("status", "Disabled") if isinstance(versioning, dict) else None
        if versioning_status in {"Disabled", "Suspended"}:
            findings.append(_finding(
                bucket, "VERSIONING_DISABLED", "INFO",
                "S3 bucket versioning is not enabled",
                f"Object versioning is {versioning_status.lower()} for this bucket.",
                {"versioning_status": versioning_status},
                "Review whether versioning is required for recovery from "
                "accidental deletion or overwrite."
            ))

    return findings
