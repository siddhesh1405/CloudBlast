"""Run Phase 17.1 read-only AWS inventory and save a local JSON report."""
import argparse
import json
from pathlib import Path

from aws_live_discovery import collect_inventory, collect_multi_region_inventory, create_session, safe_error_message
from live_integration import inventory_to_dependency_map, merge_dependency_maps


def main():
    parser = argparse.ArgumentParser(description="CloudBlast read-only AWS inventory")
    parser.add_argument("--region", default=None, help="AWS region (default: AWS_REGION or eu-north-1)")
    parser.add_argument("--profile", default=None, help="Optional AWS CLI profile; otherwise use boto3 credential chain")
    parser.add_argument("--vpc-id", action="append", dest="vpc_ids", help="Restrict inventory to a VPC; repeatable")
    parser.add_argument("--regions", nargs="+", help="Optional list of regions; partial failures are recorded")
    parser.add_argument("--dependency-map", help="Existing map to merge with discovered resources")
    parser.add_argument("--model-output", help="Optional normalised CloudBlast dependency-map output")
    parser.add_argument("--output", default="monitoring/reports/latest_live_aws_inventory.json")
    args = parser.parse_args()

    try:
        session = create_session(region=args.region, profile=args.profile)
        report = collect_multi_region_inventory(session, args.regions, args.vpc_ids) if args.regions else collect_inventory(session, vpc_ids=args.vpc_ids)
    except Exception as exc:
        raise SystemExit(safe_error_message(exc)) from None

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    if args.model_output:
        inventories = report["regions"] if "regions" in report else [report]
        models = [inventory_to_dependency_map(item) for item in inventories]
        model = models[0] if models else {"resources": [], "dependencies": []}
        for next_model in models[1:]:
            model = merge_dependency_maps(model, next_model)
        if args.dependency_map:
            model = merge_dependency_maps(json.loads(Path(args.dependency_map).read_text(encoding="utf-8")), model)
        model_path = Path(args.model_output); model_path.parent.mkdir(parents=True, exist_ok=True)
        model_path.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    print(f"Read-only inventory saved: {output}")
    print(f"Region: {report['region']} | VPCs: {len(report['vpcs'])} | EC2 instances: {len(report['ec2_instances'])}")
    print("AWS resource modifications: none")


if __name__ == "__main__":
    main()
