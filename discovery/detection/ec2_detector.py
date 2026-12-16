
"""Read-only EC2 health detection."""


def detect_ec2_issues(dependency_map):
    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    resources = dependency_map.get("resources")

    if not isinstance(resources, list):
        raise ValueError("Dependency map must contain a resources list.")

    findings = []

    def add_finding(instance, code, severity, title, description,
                    evidence, recommendation):
        findings.append({
            "finding_id": f"EC2-{code}-{instance['id']}",
            "category": "availability",
            "code": code,
            "severity": severity,
            "resource_id": instance["id"],
            "resource_type": "EC2Instance",
            "title": title,
            "description": description,
            "evidence": evidence,
            "recommendation": recommendation
        })

    for instance in resources:
        if instance.get("type") != "EC2Instance":
            continue

        state = instance.get("state", "unknown")
        instance_id = instance["id"]

        if state == "stopped":
            add_finding(
                instance, "INSTANCE_STOPPED", "INFO",
                "EC2 instance is stopped",
                "The discovered EC2 instance is currently stopped.",
                {"state": state},
                "Confirm whether the stopped state is intentional."
            )

        elif state in {"pending", "stopping"}:
            add_finding(
                instance, "INSTANCE_TRANSITIONING", "INFO",
                "EC2 instance is transitioning",
                "The instance is currently changing operational state.",
                {"state": state},
                "Recheck the instance after its state transition completes."
            )

        elif state == "running":
            system_status = instance.get("system_status")
            instance_status = instance.get("instance_status")

            if system_status == "impaired":
                add_finding(
                    instance, "SYSTEM_STATUS_FAILED", "CRITICAL",
                    "EC2 system status check failed",
                    "AWS reports an impaired underlying system status.",
                    {"system_status": system_status},
                    "Investigate the underlying host or AWS infrastructure "
                    "issue and evaluate supported recovery options."
                )

            elif system_status == "not_available":
                add_finding(
                    instance, "SYSTEM_STATUS_UNAVAILABLE", "INFO",
                    "EC2 system status is unavailable",
                    "The system status check could not be collected.",
                    {"system_status": system_status},
                    "Verify the required EC2 status-check permissions."
                )

            if instance_status == "impaired":
                add_finding(
                    instance, "INSTANCE_STATUS_FAILED", "HIGH",
                    "EC2 instance status check failed",
                    "AWS reports an impaired instance-level status check.",
                    {"instance_status": instance_status},
                    "Investigate operating system, networking and instance "
                    "configuration health before considering recovery."
                )

            elif instance_status == "not_available":
                add_finding(
                    instance, "INSTANCE_STATUS_UNAVAILABLE", "INFO",
                    "EC2 instance status is unavailable",
                    "The instance status check could not be collected.",
                    {"instance_status": instance_status},
                    "Verify the required EC2 status-check permissions."
                )

        elif state == "terminated":
            continue

        else:
            add_finding(
                instance, "UNKNOWN_INSTANCE_STATE", "INFO",
                "EC2 instance state is unknown",
                "CloudBlast could not classify the discovered instance state.",
                {"state": state},
                "Verify the instance discovery data."
            )

    return findings
