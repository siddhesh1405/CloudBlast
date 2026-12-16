from detection.finding_registry import (
    DETECTOR_FINDING_CODES,
    all_detector_finding_codes,
    validate_recovery_coverage,
)
from recovery.recovery_decision_engine import RECOVERY_RULES


def test_detector_registry_contains_all_four_categories():
    assert set(DETECTOR_FINDING_CODES) == {"network", "security", "ec2", "s3"}


def test_detector_finding_codes_are_unique_across_categories():
    categories = list(DETECTOR_FINDING_CODES.values())
    for index, category in enumerate(categories):
        for other in categories[index + 1:]:
            assert category.isdisjoint(other)


def test_registry_contains_twenty_one_finding_codes():
    assert len(all_detector_finding_codes()) == 21


def test_all_eleven_recovery_rules_match_detector_codes():
    report = validate_recovery_coverage(RECOVERY_RULES)
    assert report["recovery_rule_count"] == 11
    assert report["coverage_count"] == 11
    assert report["orphaned_recovery_rules"] == []
    assert report["coverage_percentage"] == 52.38


def test_ten_findings_remain_investigation_only():
    report = validate_recovery_coverage(RECOVERY_RULES)
    assert report["unsupported_codes"] == [
        "INSTANCE_STATUS_UNAVAILABLE",
        "INSTANCE_STOPPED",
        "INSTANCE_TRANSITIONING",
        "NO_ACTIVE_INTERNET_DEFAULT_ROUTE",
        "NO_EFFECTIVE_ROUTE_TABLE",
        "PUBLIC_INBOUND_PORT",
        "SUBNET_NO_AVAILABLE_IPV4_ADDRESSES",
        "SYSTEM_STATUS_UNAVAILABLE",
        "UNKNOWN_INSTANCE_STATE",
        "WORLD_OPEN_ALL_TRAFFIC",
    ]


def test_expected_detector_codes_have_recovery_rules():
    expected = {
        "VERSIONING_DISABLED",
        "PUBLIC_BUCKET_POLICY",
        "PUBLIC_BUCKET_ACL",
        "PUBLIC_ACCESS_BLOCK_MISSING",
        "PUBLIC_ACCESS_BLOCK_DISABLED",
        "DEFAULT_ENCRYPTION_MISSING",
        "PUBLIC_SSH_ACCESS",
        "PUBLIC_RDP_ACCESS",
        "BLACKHOLE_ROUTE",
        "SYSTEM_STATUS_FAILED",
        "INSTANCE_STATUS_FAILED",
    }
    assert set(RECOVERY_RULES) == expected


def test_orphaned_recovery_rule_is_detected():
    rules = dict(RECOVERY_RULES)
    rules["NOT_A_REAL_FINDING"] = {}
    report = validate_recovery_coverage(
        rules,
        detected_codes={"VERSIONING_DISABLED"},
    )
    assert "NOT_A_REAL_FINDING" in report["orphaned_recovery_rules"]
    assert report["is_consistent"] is False


def test_unknown_detector_code_is_reported_as_unsupported():
    report = validate_recovery_coverage(
        RECOVERY_RULES,
        detected_codes={"NEW_TEST_FINDING"},
    )
    assert report["unsupported_codes"] == ["NEW_TEST_FINDING"]
    assert report["orphaned_recovery_rules"] == sorted(RECOVERY_RULES)


def test_empty_observed_findings_do_not_break_registry_coverage():
    report = validate_recovery_coverage(RECOVERY_RULES, detected_codes=set())
    assert report["detected_code_count"] == 0
    assert report["coverage_percentage"] == 100.0
