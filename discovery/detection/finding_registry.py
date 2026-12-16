"""Finding-code contract for the integrated CloudBlast detectors."""

DETECTOR_FINDING_CODES = {
    "network": {
        "BLACKHOLE_ROUTE",
        "NO_EFFECTIVE_ROUTE_TABLE",
        "NO_ACTIVE_INTERNET_DEFAULT_ROUTE",
        "SUBNET_NO_AVAILABLE_IPV4_ADDRESSES",
    },
    "security": {
        "WORLD_OPEN_ALL_TRAFFIC",
        "PUBLIC_SSH_ACCESS",
        "PUBLIC_RDP_ACCESS",
        "PUBLIC_INBOUND_PORT",
    },
    "ec2": {
        "INSTANCE_STOPPED",
        "INSTANCE_TRANSITIONING",
        "SYSTEM_STATUS_FAILED",
        "SYSTEM_STATUS_UNAVAILABLE",
        "INSTANCE_STATUS_FAILED",
        "INSTANCE_STATUS_UNAVAILABLE",
        "UNKNOWN_INSTANCE_STATE",
    },
    "s3": {
        "PUBLIC_BUCKET_POLICY",
        "PUBLIC_BUCKET_ACL",
        "PUBLIC_ACCESS_BLOCK_MISSING",
        "PUBLIC_ACCESS_BLOCK_DISABLED",
        "DEFAULT_ENCRYPTION_MISSING",
        "VERSIONING_DISABLED",
    },
}

# Codes for which CloudBlast deliberately has no autonomous safe fix. They
# remain visible as findings and are explicitly routed to an operator.
MANUAL_INTERVENTION_CODES = {
    "BLACKHOLE_ROUTE", "NO_EFFECTIVE_ROUTE_TABLE", "NO_ACTIVE_INTERNET_DEFAULT_ROUTE", "SUBNET_NO_AVAILABLE_IPV4_ADDRESSES",
    "WORLD_OPEN_ALL_TRAFFIC", "PUBLIC_SSH_ACCESS", "PUBLIC_RDP_ACCESS", "PUBLIC_INBOUND_PORT",
    "INSTANCE_STOPPED", "INSTANCE_TRANSITIONING", "SYSTEM_STATUS_FAILED", "SYSTEM_STATUS_UNAVAILABLE",
    "INSTANCE_STATUS_FAILED", "INSTANCE_STATUS_UNAVAILABLE", "UNKNOWN_INSTANCE_STATE",
    "PUBLIC_BUCKET_POLICY", "PUBLIC_BUCKET_ACL", "PUBLIC_ACCESS_BLOCK_MISSING",
    "PUBLIC_ACCESS_BLOCK_DISABLED", "DEFAULT_ENCRYPTION_MISSING",
}

def all_detector_finding_codes():
    """Return all known finding codes emitted by integrated detectors."""
    return set().union(*DETECTOR_FINDING_CODES.values())


def validate_recovery_coverage(recovery_rules, detected_codes=None):
    """Compare recovery rules against codes observed or declared by detectors.

    Returns a report rather than assuming every finding needs an action.
    Unsupported codes are valid and remain investigation-only.
    """
    if not isinstance(recovery_rules, dict):
        raise ValueError("Recovery rules must be a dictionary.")

    codes = (
        all_detector_finding_codes()
        if detected_codes is None
        else set(detected_codes)
    )

    rule_codes = set(recovery_rules)

    return {
        "detected_code_count": len(codes),
        "recovery_rule_count": len(rule_codes),
        "supported_codes": sorted(codes & rule_codes),
        "unsupported_codes": sorted(codes - rule_codes),
        "orphaned_recovery_rules": sorted(rule_codes - codes),
        "coverage_count": len(codes & rule_codes),
        "coverage_percentage": (
            round(100 * len(codes & rule_codes) / len(codes), 2)
            if codes else 100.0
        ),
        "is_consistent": not bool(rule_codes - codes),
    }
