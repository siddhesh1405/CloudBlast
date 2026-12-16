"""Run complete read-only CloudBlast discovery and detection."""

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import resource_discovery

from ec2_s3_discovery import (
    discover_ec2_instances,
    discover_s3_buckets,
    add_ec2_s3_to_dependency_map
)

from detection.detection_engine import (
    run_detection,
    save_detection_report
)


BASE_DIR = Path(__file__).resolve().parent
DEPENDENCY_MAP_PATH = BASE_DIR / "dependency_map.json"
REPORT_PATH = (
    BASE_DIR / "monitoring" / "reports" / "latest_detection_report.json"
)
BACKUP_DIR = BASE_DIR / "monitoring" / "snapshots" / "map_backups"


def save_json(data, path):
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = path.with_suffix(path.suffix + ".tmp")

    with temporary_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    temporary_path.replace(path)


def main():
    print("\nCloudBlast - Complete AWS Discovery")
    print(f"Region: {resource_discovery.AWS_REGION}")
    print("Mode: READ ONLY")

    session = resource_discovery.create_aws_session()

    vpc = resource_discovery.discover_vpc(session)

    if not vpc:
        print("No configured VPC found. Discovery stopped.")
        return

    vpc_id = vpc["VpcId"]

    subnets = resource_discovery.discover_subnets(session, vpc_id)
    gateways = resource_discovery.discover_internet_gateways(
        session, vpc_id
    )
    route_tables = resource_discovery.discover_route_tables(
        session, vpc_id
    )
    security_groups = resource_discovery.discover_security_groups(
        session, vpc_id
    )
    network_interfaces = (
        resource_discovery.discover_network_interfaces(session, vpc_id)
    )

    dependency_map = resource_discovery.build_dependency_map(
        vpc,
        subnets,
        gateways,
        route_tables,
        security_groups,
        network_interfaces
    )

    # Discover EC2 instances and S3 buckets.
    ec2_instances = discover_ec2_instances(session, vpc_id)
    s3_buckets = discover_s3_buckets(session)

    # Merge the newly discovered resources.
    dependency_map = add_ec2_s3_to_dependency_map(
        dependency_map,
        ec2_instances,
        s3_buckets
    )

    # Preserve the previous dependency map before replacing it.
    if DEPENDENCY_MAP_PATH.exists():
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now(timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ"
        )

        backup_path = (
            BACKUP_DIR / f"dependency_map_{timestamp}.json"
        )

        shutil.copy2(DEPENDENCY_MAP_PATH, backup_path)
        print(f"\nPrevious map backed up to: {backup_path}")

    save_json(dependency_map, DEPENDENCY_MAP_PATH)

    # Run all four integrated detectors.
    report = run_detection(
        dependency_map,
        include_impact=True
    )

    save_detection_report(report, REPORT_PATH)

    resource_counts = {}

    for resource in dependency_map["resources"]:
        resource_type = resource["type"]
        resource_counts[resource_type] = (
            resource_counts.get(resource_type, 0) + 1
        )

    print("\nDiscovery completed.")
    print(f"Resources: {len(dependency_map['resources'])}")
    print(f"Dependencies: {len(dependency_map['dependencies'])}")

    print("\nResources by type:")
    for resource_type, count in sorted(resource_counts.items()):
        print(f"  {resource_type}: {count}")

    print("\nDetection summary:")
    print(json.dumps(report["summary"], indent=4))

    print(f"\nDependency map: {DEPENDENCY_MAP_PATH}")
    print(f"Detection report: {REPORT_PATH}")
    print("\nCloudBlast discovery finished successfully.")


if __name__ == "__main__":
    main()