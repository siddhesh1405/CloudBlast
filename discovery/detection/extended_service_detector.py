"""Read-only checks for the optional EBS, Lambda, and ELBv2 inventory."""


def detect_extended_service_issues(dependency_map):
    findings = []
    for resource in dependency_map.get("resources", []):
        kind, resource_id = resource.get("type"), resource.get("id")
        if kind == "EBSVolume" and resource.get("encrypted") is False:
            findings.append({
                "finding_id": f"EBS-UNENCRYPTED-{resource_id}", "category": "security",
                "code": "EBS_VOLUME_UNENCRYPTED", "severity": "MEDIUM",
                "resource_id": resource_id, "resource_type": kind,
                "title": "EBS volume reports encryption disabled",
                "description": "The discovered volume configuration reports that encryption is disabled; data exposure or impact is not established.",
                "evidence": {"encrypted": False, "volume_state": resource.get("state"),
                             "volume_type": resource.get("volume_type")},
                "recommendation": "Review the data classification and account requirements, then plan an approved encryption change if needed."
            })
        if kind == "TargetGroup" and resource.get("health_observation_status") == "available":
            unhealthy = resource.get("unhealthy_targets", [])
            if unhealthy:
                findings.append({
                    "finding_id": f"ELB-UNHEALTHY-TARGETS-{resource_id}", "category": "availability",
                    "code": "LOAD_BALANCER_UNHEALTHY_TARGETS", "severity": "MEDIUM",
                    "resource_id": resource_id, "resource_type": kind,
                    "title": "Load balancer target group has unhealthy targets",
                    "description": "AWS reported one or more registered targets as unhealthy during this read-only scan; customer impact is not confirmed.",
                    "evidence": {"unhealthy_target_count": len(unhealthy), "targets": unhealthy},
                    "recommendation": "Review each target and health-check reason before making changes."
                })
        if kind == "LambdaFunction" and (resource.get("state") == "Failed"
                or resource.get("last_update_status") == "Failed"):
            findings.append({
                "finding_id": f"LAMBDA-FAILED-STATE-{resource_id}", "category": "availability",
                "code": "LAMBDA_FUNCTION_FAILED_STATE", "severity": "MEDIUM",
                "resource_id": resource_id, "resource_type": kind,
                "title": "Lambda function reports a failed state or update",
                "description": "Lambda's discovered configuration reports a failed state or update; invocation impact is not confirmed.",
                "evidence": {"state": resource.get("state"),
                             "last_update_status": resource.get("last_update_status")},
                "recommendation": "Review the Lambda state reason and deployment logs before deciding on a fix."
            })
    return findings
