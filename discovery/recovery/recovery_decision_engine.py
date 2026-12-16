"""Policy-driven, recommendation-only recovery decision engine."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from detection.finding_registry import validate_recovery_coverage

ENGINE_NAME = "CloudBlast Recovery Decision Engine"
POLICY_VERSION = "cloudblast-recovery-policy-1.1.0"

RISK_ORDER = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}

# These are proposed actions, not executable AWS operations.
RECOVERY_RULES = {
    "VERSIONING_DISABLED": {
        "action_type": "ENABLE_S3_VERSIONING",
        "action_title": "Enable S3 bucket versioning",
        "risk": "MEDIUM",
        "approval_required": True,
        "preconditions": [
            "Confirm that the bucket requires object recovery protection.",
            "Confirm that the bucket owner approves versioning.",
            "Review storage growth and lifecycle cost implications.",
            "Verify that the bucket is not subject to conflicting policies."
        ],
        "expected_impact": (
            "Future object overwrites and deletions can retain previous "
            "object versions, subject to versioning behaviour and permissions."
        ),
        "rollback": (
            "Versioning can be suspended, but previously created object "
            "versions are not automatically removed. Review retained versions "
            "and lifecycle policies separately."
        ),
        "validation": [
            "Read the bucket versioning configuration.",
            "Confirm that the status is Enabled.",
            "Verify that a test object overwrite creates a previous version, "
            "in a controlled test environment."
        ]
    },
    "PUBLIC_BUCKET_POLICY": {
        "action_type": "REVIEW_S3_BUCKET_POLICY",
        "action_title": "Review and restrict public S3 bucket policy",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Retrieve and review the complete bucket policy.",
            "Identify legitimate public access requirements.",
            "Identify affected applications and principals.",
            "Prepare a validated replacement policy."
        ],
        "expected_impact": (
            "May reduce unintended public access, but an overly restrictive "
            "policy could interrupt legitimate access."
        ),
        "rollback": (
            "Restore the previously approved bucket policy after checking "
            "that restoring it does not reintroduce unintended exposure."
        ),
        "validation": [
            "Re-read the bucket policy.",
            "Check the resulting public-access status.",
            "Test legitimate application access."
        ]
    },
    "PUBLIC_BUCKET_ACL": {
        "action_type": "REVIEW_S3_BUCKET_ACL",
        "action_title": "Review and restrict public S3 ACL grants",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Inspect all ACL grants and grantee identities.",
            "Confirm whether any public or authenticated-user access is required.",
            "Check bucket ownership and object ownership settings.",
            "Prepare an approved ACL correction."
        ],
        "expected_impact": (
            "May restrict unintended access to bucket objects or the bucket."
        ),
        "rollback": (
            "Restore the recorded ACL only after confirming that doing so "
            "does not restore unsafe access."
        ),
        "validation": [
            "Re-read the bucket ACL.",
            "Confirm that unintended grants are absent.",
            "Test legitimate access paths."
        ]
    },
    "PUBLIC_ACCESS_BLOCK_MISSING": {
        "action_type": "REVIEW_S3_PUBLIC_ACCESS_BLOCK",
        "action_title": "Configure S3 Block Public Access",
        "risk": "MEDIUM",
        "approval_required": True,
        "preconditions": [
            "Inspect bucket policy and ACL requirements.",
            "Check account-level public access block settings.",
            "Confirm whether public access is intentionally required."
        ],
        "expected_impact": (
            "Can prevent public policies and ACLs from granting access, "
            "depending on the selected settings."
        ),
        "rollback": (
            "Restore the previous settings only with explicit approval "
            "and a documented justification."
        ),
        "validation": [
            "Read back all four bucket-level public access block settings.",
            "Review account-level settings separately.",
            "Test required application access."
        ]
    },
    "PUBLIC_ACCESS_BLOCK_DISABLED": {
        "action_type": "REVIEW_S3_PUBLIC_ACCESS_BLOCK",
        "action_title": "Review and enable S3 Block Public Access settings",
        "risk": "MEDIUM",
        "approval_required": True,
        "preconditions": [
            "Identify which public access block settings are disabled.",
            "Review intended public access requirements.",
            "Check account-level public access block settings."
        ],
        "expected_impact": (
            "May prevent unintended public access but can affect legitimate "
            "publicly accessible workloads."
        ),
        "rollback": (
            "Restore the recorded settings only with explicit approval."
        ),
        "validation": [
            "Read back all four settings.",
            "Verify expected bucket access behaviour."
        ]
    },
    "DEFAULT_ENCRYPTION_MISSING": {
        "action_type": "REVIEW_S3_ENCRYPTION",
        "action_title": "Configure S3 default encryption",
        "risk": "MEDIUM",
        "approval_required": True,
        "preconditions": [
            "Identify the required encryption standard.",
            "Check whether a customer-managed KMS key is required.",
            "Review key permissions and application dependencies."
        ],
        "expected_impact": (
            "Protects new objects using the selected default encryption "
            "configuration. Existing objects may require separate review."
        ),
        "rollback": (
            "Restore the previous encryption configuration only after "
            "reviewing data protection requirements."
        ),
        "validation": [
            "Read back the bucket encryption configuration.",
            "Upload a controlled test object.",
            "Verify the resulting encryption metadata."
        ]
    },
    "PUBLIC_SSH_ACCESS": {
        "action_type": "REVIEW_SSH_INGRESS",
        "action_title": "Restrict public SSH ingress",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Identify legitimate SSH administration sources.",
            "Confirm alternative management access.",
            "Inspect all attached Security Groups.",
            "Prepare an approved replacement ingress rule."
        ],
        "expected_impact": (
            "Reduces public SSH exposure but may interrupt legitimate "
            "administrative access."
        ),
        "rollback": (
            "Restore the previously recorded rule only after confirming "
            "that the source range is approved."
        ),
        "validation": [
            "Read back Security Group ingress rules.",
            "Confirm that SSH is restricted to approved sources.",
            "Test approved management connectivity."
        ]
    },
    "PUBLIC_RDP_ACCESS": {
        "action_type": "REVIEW_RDP_INGRESS",
        "action_title": "Restrict public RDP ingress",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Identify legitimate remote desktop administration sources.",
            "Confirm alternative management access.",
            "Inspect all attached Security Groups.",
            "Prepare an approved replacement ingress rule."
        ],
        "expected_impact": (
            "Reduces public RDP exposure but may interrupt legitimate "
            "remote administration."
        ),
        "rollback": (
            "Restore only a previously approved source range after review."
        ),
        "validation": [
            "Read back Security Group ingress rules.",
            "Confirm RDP is restricted to approved sources.",
            "Test approved remote access."
        ]
    },
    "BLACKHOLE_ROUTE": {
        "action_type": "REVIEW_ROUTE_RESTORATION",
        "action_title": "Review and restore an invalid route",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Identify the intended route destination and target.",
            "Confirm that the target resource exists and is available.",
            "Inspect the route table and associated subnets.",
            "Retrieve an approved previous route configuration."
        ],
        "expected_impact": (
            "May restore connectivity for resources using the affected "
            "route table."
        ),
        "rollback": (
            "Restore the recorded route table state after validating "
            "the consequences of the change."
        ),
        "validation": [
            "Read back the route table.",
            "Confirm that the route is active.",
            "Run controlled connectivity tests."
        ]
    },
    "SYSTEM_STATUS_FAILED": {
        "action_type": "REVIEW_EC2_RECOVERY",
        "action_title": "Assess EC2 system recovery options",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Confirm that the instance is still impaired.",
            "Inspect system status check details and recent events.",
            "Check application availability and dependencies.",
            "Review backup and recovery options."
        ],
        "expected_impact": (
            "Recovery may restore instance availability but could cause "
            "interruption or data loss depending on the selected operation."
        ),
        "rollback": (
            "Use the approved recovery or restoration procedure. A reboot "
            "or instance recovery operation cannot always be reversed."
        ),
        "validation": [
            "Recheck EC2 system status.",
            "Verify instance and application health.",
            "Check dependent resource availability."
        ]
    },
    "INSTANCE_STATUS_FAILED": {
        "action_type": "REVIEW_EC2_RECOVERY",
        "action_title": "Assess EC2 instance recovery options",
        "risk": "HIGH",
        "approval_required": True,
        "preconditions": [
            "Confirm that the instance status check remains impaired.",
            "Inspect operating system and application health.",
            "Check recent system and application events.",
            "Review backup and recovery options."
        ],
        "expected_impact": (
            "Recovery may restore instance availability but could cause "
            "service interruption."
        ),
        "rollback": (
            "Use the approved recovery procedure. Some recovery operations "
            "cannot be reversed."
        ),
        "validation": [
            "Recheck EC2 instance status.",
            "Verify application health.",
            "Check dependent resource availability."
        ]
    }
}


def _stable_decision_id(diagnosis_id, finding_id, action_type):
    raw = f"{diagnosis_id}|{finding_id}|{action_type}"
    return "REC-" + hashlib.sha256(
        raw.encode("utf-8")
    ).hexdigest()[:12].upper()


def _validate_inputs(diagnosis_report):
    if not isinstance(diagnosis_report, dict):
        raise ValueError("Diagnosis report must be a dictionary.")

    if not isinstance(diagnosis_report.get("diagnoses"), list):
        raise ValueError("Diagnosis report must contain a diagnoses list.")


def _policy_decision(rule, policy):
    risk = rule["risk"]
    minimum_confidence = policy.get("minimum_confidence", "LOW")

    confidence_order = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3
    }

    # Current policy is recommendation-only. Even an action marked
    # auto-eligible is never executed by this module.
    eligible = (
        risk in policy.get("auto_eligible_risks", [])
        and confidence_order.get(minimum_confidence, 1) <= 1
        and not rule["approval_required"]
    )

    if eligible:
        return {
            "decision": "AUTO_EXECUTION_ELIGIBLE",
            "approval_required": False,
            "execution_enabled": False,
            "reason": (
                "Policy permits this risk level, but this engine does not "
                "execute recovery actions."
            )
        }

    return {
        "decision": "HUMAN_APPROVAL_REQUIRED",
        "approval_required": True,
        "execution_enabled": False,
        "reason": (
            "Recovery execution is disabled in this batch. "
            "Human approval is required before any future execution."
        )
    }


def generate_recovery_decisions(
    diagnosis_report,
    policy=None
):
    """Generate recovery proposals without executing any action."""

    _validate_inputs(diagnosis_report)

    detected_codes = {
        evidence.get("code")
        for diagnosis in diagnosis_report["diagnoses"]
        for evidence in diagnosis.get("evidence", [])
        if evidence.get("code")
    }

    # Registry coverage uses the complete declared detector-code contract.
    # Observed coverage is reported separately for this diagnosis run.
    coverage_report = validate_recovery_coverage(RECOVERY_RULES)
    observed_supported = sorted(detected_codes & set(RECOVERY_RULES))
    observed_unsupported = sorted(detected_codes - set(RECOVERY_RULES))
    coverage_report.update({
        "observed_findings": sorted(detected_codes),
        "observed_supported_findings": observed_supported,
        "observed_unsupported_findings": observed_unsupported,
        "observed_finding_count": len(detected_codes),
        "observed_supported_count": len(observed_supported),
        "observed_unsupported_count": len(observed_unsupported),
        "observed_coverage_percentage": (
            round(100 * len(observed_supported) / len(detected_codes), 2)
            if detected_codes else 100.0
        ),
    })

    effective_policy = {
        "mode": "recommendation_only",
        "auto_eligible_risks": [],
        "minimum_confidence": "LOW"
    }

    if policy:
        if not isinstance(policy, dict):
            raise ValueError("Policy must be a dictionary.")
        effective_policy.update(policy)

    if effective_policy["mode"] != "recommendation_only":
        raise ValueError(
            "This version supports recommendation_only mode exclusively."
        )

    decisions = []

    for diagnosis in diagnosis_report["diagnoses"]:
        diagnosis_id = diagnosis.get("diagnosis_id", "UNKNOWN")
        confidence = diagnosis.get("confidence", {}).get(
            "level", "LOW"
        )

        for evidence in diagnosis.get("evidence", []):
            finding_id = evidence.get("finding_id", "UNKNOWN")
            finding_code = evidence.get("code")

            rule = RECOVERY_RULES.get(finding_code)

            if not rule:
                decisions.append({
                    "decision_id": _stable_decision_id(
                        diagnosis_id,
                        finding_id,
                        "NO_SUPPORTED_ACTION"
                    ),
                    "diagnosis_id": diagnosis_id,
                    "finding_id": finding_id,
                    "finding_code": finding_code,
                    "status": "NO_SUPPORTED_ACTION",
                    "action": None,
                    "risk": "UNASSESSED",
                    "approval": {
                        "decision": "NOT_APPLICABLE",
                        "approval_required": True,
                        "execution_enabled": False,
                        "reason": (
                            "No validated recovery rule exists for this finding."
                        )
                    },
                    "confidence": confidence,
                    "policy_version": POLICY_VERSION,
                    "created_at": datetime.now(timezone.utc).isoformat()
                })
                continue

            action = {
                "type": rule["action_type"],
                "title": rule["action_title"],
                "preconditions": list(rule["preconditions"]),
                "expected_impact": rule["expected_impact"],
                "rollback_strategy": rule["rollback"],
                "validation_steps": list(rule["validation"])
            }

            approval = _policy_decision(rule, effective_policy)

            decisions.append({
                "decision_id": _stable_decision_id(
                    diagnosis_id,
                    finding_id,
                    rule["action_type"]
                ),
                "diagnosis_id": diagnosis_id,
                "finding_id": finding_id,
                "finding_code": finding_code,
                "status": "PROPOSED",
                "action": action,
                "risk": rule["risk"],
                "approval": approval,
                "confidence": confidence,
                "policy_version": POLICY_VERSION,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "source_resource": {
                    "resource_id": evidence.get("resource_id"),
                    "resource_type": evidence.get("resource_type")
                }
            })

    decisions.sort(
        key=lambda item: (
            -RISK_ORDER.get(item["risk"], 0),
            item["decision_id"]
        )
    )

    summary = {
        "total_decisions": len(decisions),
        "proposed_actions": sum(
            item["status"] == "PROPOSED" for item in decisions
        ),
        "unsupported_findings": sum(
            item["status"] == "NO_SUPPORTED_ACTION" for item in decisions
        ),
        "human_approval_required": sum(
            item["approval"]["approval_required"]
            for item in decisions
        ),
        "execution_enabled": False
    }

    return {
        "schema_version": 2,
        "policy_version": POLICY_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine": ENGINE_NAME,
        "mode": "recommendation_only",
        "read_only": True,
        "summary": summary,
        "decisions": decisions,
        "finding_code_coverage": coverage_report,
    }


def save_recovery_decisions(decision_report, file_path):
    """Save recovery decisions as JSON."""

    if not isinstance(decision_report, dict):
        raise ValueError("Decision report must be a dictionary.")

    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = path.with_suffix(path.suffix + ".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(decision_report, file, indent=4)

    temporary_path.replace(path)
