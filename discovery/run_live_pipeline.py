"""Run the read-only end-to-end workflow against a configured AWS account."""
import argparse
import json
import math
from datetime import datetime, timezone
from pathlib import Path

from aws_live_discovery import collect_multi_region_inventory, create_session
from pipeline import run_pipeline


def _positive_threshold(value):
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("threshold must be a non-negative number") from exc
    if not math.isfinite(parsed) or parsed < 0:
        raise argparse.ArgumentTypeError("threshold must be a finite non-negative number")
    return parsed


def build_live_report(regions, profile=None, include_iam_instance_profiles=False,
                      metric_thresholds=None, include_s3_request_metrics=False,
                      include_research_extensions=True, include_iam_inventory=False,
                      include_audit_evidence=False):
    """Collect a report using AWS read APIs only; safe to reuse for local polling."""
    if not regions:
        raise ValueError("At least one AWS region is required.")
    session = create_session(region=regions[0], profile=profile)
    inventories = collect_multi_region_inventory(
        session, regions, include_iam_instance_profiles=include_iam_instance_profiles,
        include_s3_request_metrics=include_s3_request_metrics,
        include_research_extensions=include_research_extensions,
        include_iam_inventory=include_iam_inventory,
        include_audit_evidence=include_audit_evidence)
    bundles = []
    for inventory in inventories["regions"]:
        region_session = create_session(region=inventory["region"], profile=profile)
        bundles.append(run_pipeline(inventory, region_session, metric_thresholds=metric_thresholds))
    return {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": "read_only", "regions": bundles,
            "collection_errors": inventories["collection_errors"],
            "account_operation_status": inventories.get("account_operation_status", {}),
            "scope_coverage": inventories.get("scope_coverage", {}),
            "s3_buckets_outside_selected_regions": inventories.get("s3_buckets_outside_selected_regions", []),
            "collection_status": inventories["collection_status"],
            "aws_api_mutations_performed": False}


def write_report(report, output_path):
    """Atomically replace a saved report so the dashboard never reads half a scan."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    temporary.replace(path)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--regions", nargs="+", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--output", default="monitoring/reports/latest_live_bundle.json")
    parser.add_argument("--include-iam-instance-profiles", action="store_true",
        help="Read IAM instance-profile role membership (requires iam:GetInstanceProfile). Does not evaluate permissions.")
    parser.add_argument("--include-s3-request-metrics", action="store_true",
        help="Read existing S3 request-metric configurations and collect available one-minute CloudWatch metrics. Requires s3:GetMetricsConfiguration; creates no configuration.")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--include-research-extensions", dest="include_research_extensions", action="store_true",
        help="Include the supported EBS, Lambda, ELBv2, and S3 notification collectors (enabled by default).")
    scope.add_argument("--basic-scope-only", dest="include_research_extensions", action="store_false",
        help="Skip EBS, Lambda, ELBv2, and S3 notification collection.")
    parser.set_defaults(include_research_extensions=True)
    parser.add_argument("--include-iam-inventory", action="store_true",
        help="Read IAM users, groups, roles, local policies, memberships, and managed policy attachments. Does not read policy documents or calculate effective permissions.")
    parser.add_argument("--include-audit-evidence", action="store_true",
        help="Read existing AWS Config recorder/history and the last 24 hours of CloudTrail management events. Does not enable either service.")
    parser.add_argument("--s3-object-count-threshold", type=_positive_threshold,
        help="Optional operator-defined S3 NumberOfObjects alert threshold (daily metric).")
    parser.add_argument("--s3-size-threshold-bytes", type=_positive_threshold,
        help="Optional operator-defined S3 StandardStorage BucketSizeBytes alert threshold.")
    parser.add_argument("--lambda-errors-threshold", type=_positive_threshold,
        help="Optional operator-defined Lambda Errors metric threshold per collection period.")
    parser.add_argument("--lambda-throttles-threshold", type=_positive_threshold,
        help="Optional operator-defined Lambda Throttles metric threshold per collection period.")
    args = parser.parse_args()
    s3_thresholds = {}
    if args.s3_object_count_threshold is not None:
        s3_thresholds["NumberOfObjects"] = args.s3_object_count_threshold
    if args.s3_size_threshold_bytes is not None:
        s3_thresholds["BucketSizeBytes"] = args.s3_size_threshold_bytes
    metric_thresholds = {"S3Bucket": s3_thresholds} if s3_thresholds else None
    lambda_thresholds = {}
    if args.lambda_errors_threshold is not None:
        lambda_thresholds["Errors"] = args.lambda_errors_threshold
    if args.lambda_throttles_threshold is not None:
        lambda_thresholds["Throttles"] = args.lambda_throttles_threshold
    if lambda_thresholds:
        metric_thresholds = metric_thresholds or {}
        metric_thresholds["LambdaFunction"] = lambda_thresholds
    report = build_live_report(args.regions, args.profile, args.include_iam_instance_profiles,
                               metric_thresholds, args.include_s3_request_metrics,
                               args.include_research_extensions, args.include_iam_inventory,
                               args.include_audit_evidence)
    path = write_report(report, args.output)
    print(f"Read-only end-to-end report written: {path}")


if __name__ == "__main__":
    main()
