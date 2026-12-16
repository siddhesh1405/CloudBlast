"""Reproducible no-credential demonstration of the complete workflow."""
import argparse, json
from pathlib import Path
from pipeline import run_pipeline

class DemoClient:
    def get_metric_statistics(self, **kwargs):
        sample = {"Timestamp": "2026-01-01T00:00:00Z"}
        values = {"CPUUtilization": 96.0, "BucketSizeBytes": 1024.0,
                  "NumberOfObjects": 1.0}
        for statistic in kwargs["Statistics"]:
            sample[statistic] = values.get(kwargs["MetricName"], 0.0)
        return {"Datapoints": [sample]}

    def describe_vpc_attribute(self, **kwargs):
        return {"EnableNetworkAddressUsageMetrics": {"Value": False}}


class DemoSession:
    region_name = "eu-west-1"

    def client(self, name, **kwargs):
        if name in {"ec2", "cloudwatch"}:
            return DemoClient()
        raise ValueError(f"Unsupported synthetic client: {name}")


INVENTORY = {"region":"eu-west-1", "vpcs":[{"VpcId":"vpc-demo","CidrBlock":"10.0.0.0/16","State":"available"}],
 "subnets":[{"SubnetId":"subnet-demo","VpcId":"vpc-demo","CidrBlock":"10.0.1.0/24","State":"available"}],
 "security_groups":[], "ec2_instances":[{"InstanceId":"i-demo","SubnetId":"subnet-demo","State":{"Name":"running"},"SecurityGroups":[]}],
 "s3_buckets":[{"Name":"demo-versioning-disabled", "bucket_region":"eu-west-1", "versioning":{"status":"Disabled"}}], "collection_errors":[], "collection_status":"complete"}
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="monitoring/reports/latest_live_bundle.json")
    parser.add_argument("--dashboard-bundle", action="store_true")
    args = parser.parse_args()
    result = run_pipeline(INVENTORY, DemoSession())
    result["mode"] = "synthetic"
    if args.dashboard_bundle:
        result = {
            "schema_version": 1,
            "generated_at": result["generated_at"],
            "mode": "synthetic",
            "collection_status": result["inventory"]["collection_status"],
            "regions": [result],
        }
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(f"Demo report written: {path}")


if __name__ == "__main__":
    main()
