
"""Read-only EC2 and S3 discovery for CloudBlast."""

from datetime import datetime, timezone

from botocore.exceptions import ClientError


def _error_code(error):
    return error.response.get("Error", {}).get("Code", "Unknown")


def discover_ec2_instances(session, vpc_id):
    """Discover EC2 instances and their health status in a VPC."""

    ec2 = session.client("ec2")

    instance_response = ec2.describe_instances(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )

    status_response = ec2.describe_instance_status(
        Filters=[{"Name": "instance-state-name", "Values": [
            "pending", "running", "stopping", "stopped"
        ]}],
        IncludeAllInstances=True
    )

    status_by_id = {
        item["InstanceId"]: item
        for item in status_response.get("InstanceStatuses", [])
    }

    instances = []

    for reservation in instance_response.get("Reservations", []):
        for instance in reservation.get("Instances", []):
            instance_id = instance["InstanceId"]
            status = status_by_id.get(instance_id, {})

            system_status = status.get("SystemStatus", {}).get(
                "Status", "not_available"
            )
            instance_status = status.get("InstanceStatus", {}).get(
                "Status", "not_available"
            )

            network_interfaces = []

            for interface in instance.get("NetworkInterfaces", []):
                network_interfaces.append({
                    "id": interface.get("NetworkInterfaceId"),
                    "subnet_id": interface.get("SubnetId"),
                    "private_ip": interface.get("PrivateIpAddress"),
                    "public_ip": interface.get("Association", {}).get(
                        "PublicIp"
                    ),
                    "security_group_ids": [
                        group["GroupId"]
                        for group in interface.get("Groups", [])
                    ]
                })

            instances.append({
                "type": "EC2Instance",
                "id": instance_id,
                "vpc_id": instance.get("VpcId"),
                "subnet_id": instance.get("SubnetId"),
                "state": instance.get("State", {}).get("Name", "unknown"),
                "instance_type": instance.get("InstanceType"),
                "availability_zone": instance.get(
                    "Placement", {}
                ).get("AvailabilityZone"),
                "private_ip": instance.get("PrivateIpAddress"),
                "public_ip": instance.get("PublicIpAddress"),
                "system_status": system_status,
                "instance_status": instance_status,
                "network_interfaces": network_interfaces,
                "launch_time": (
                    instance["LaunchTime"].isoformat()
                    if instance.get("LaunchTime") else None
                )
            })

    return instances


def discover_s3_buckets(session):
    """
    Discover S3 buckets and their security configuration.

    Individual configuration checks are isolated so that a missing
    permission or unavailable configuration is not treated as a
    confirmed security problem.
    """

    s3 = session.client("s3")
    response = s3.list_buckets()

    buckets = []

    for bucket in response.get("Buckets", []):
        name = bucket["Name"]

        record = {
            "type": "S3Bucket",
            "id": name,
            "creation_date": (
                bucket["CreationDate"].isoformat()
                if bucket.get("CreationDate") else None
            ),
            "region": None,
            "public_access_block": None,
            "policy_status": None,
            "acl": None,
            "encryption": None,
            "versioning": None,
            "collection_errors": []
        }

        # Bucket region
        try:
            location = s3.get_bucket_location(Bucket=name)
            record["region"] = (
                location.get("LocationConstraint") or "us-east-1"
            )
        except ClientError as error:
            record["collection_errors"].append({
                "check": "region",
                "error": _error_code(error)
            })

        # Public access block
        try:
            result = s3.get_public_access_block(Bucket=name)
            record["public_access_block"] = result.get(
                "PublicAccessBlockConfiguration"
            )
        except ClientError as error:
            code = _error_code(error)
            record["public_access_block"] = {
                "status": "missing"
            } if code == "NoSuchPublicAccessBlockConfiguration" else None

            if code != "NoSuchPublicAccessBlockConfiguration":
                record["collection_errors"].append({
                    "check": "public_access_block",
                    "error": code
                })

        # Bucket policy public-access status
        try:
            result = s3.get_bucket_policy_status(Bucket=name)
            record["policy_status"] = result.get("PolicyStatus")
        except ClientError as error:
            code = _error_code(error)

            if code == "NoSuchBucketPolicy":
                record["policy_status"] = {"IsPublic": False}
            else:
                record["collection_errors"].append({
                    "check": "policy_status",
                    "error": code
                })

        # Bucket ACL
        try:
            result = s3.get_bucket_acl(Bucket=name)
            record["acl"] = result.get("Grants", [])
        except ClientError as error:
            record["collection_errors"].append({
                "check": "acl",
                "error": _error_code(error)
            })

        # Default encryption
        try:
            result = s3.get_bucket_encryption(Bucket=name)
            record["encryption"] = result.get(
                "ServerSideEncryptionConfiguration"
            )
        except ClientError as error:
            code = _error_code(error)

            if code == "ServerSideEncryptionConfigurationNotFoundError":
                record["encryption"] = {"status": "missing"}
            else:
                record["collection_errors"].append({
                    "check": "encryption",
                    "error": code
                })

        # Versioning
        try:
            result = s3.get_bucket_versioning(Bucket=name)
            record["versioning"] = {
                "status": result.get("Status", "Disabled"),
                "mfa_delete": result.get("MFADelete", "Disabled")
            }
        except ClientError as error:
            record["collection_errors"].append({
                "check": "versioning",
                "error": _error_code(error)
            })

        buckets.append(record)

    return buckets


def add_ec2_s3_to_dependency_map(dependency_map, ec2_instances, s3_buckets):
    """Merge EC2 and S3 resources into a dependency map idempotently."""

    if not isinstance(dependency_map, dict):
        raise ValueError("Dependency map must be a dictionary.")

    if not isinstance(dependency_map.get("resources"), list):
        raise ValueError("Dependency map must contain a resources list.")

    if not isinstance(dependency_map.get("dependencies"), list):
        raise ValueError("Dependency map must contain a dependencies list.")

    result = {
        "resources": [dict(item) for item in dependency_map["resources"]],
        "dependencies": [
            dict(item) for item in dependency_map["dependencies"]
        ]
    }

    # Index existing resources so repeat runs update rather than duplicate.
    resource_index = {
        (item["type"], item["id"]): index
        for index, item in enumerate(result["resources"])
    }

    def upsert_resource(resource):
        key = (resource["type"], resource["id"])

        if key in resource_index:
            index = resource_index[key]
            result["resources"][index].update(resource)
        else:
            resource_index[key] = len(result["resources"])
            result["resources"].append(dict(resource))

    # Index existing dependencies to prevent duplicate relationships.
    dependency_keys = {
        (
            item.get("source"),
            item.get("source_type"),
            item.get("target"),
            item.get("target_type"),
            item.get("relationship"),
            item.get("destination")
        )
        for item in result["dependencies"]
    }

    def add_dependency(dependency):
        key = (
            dependency.get("source"),
            dependency.get("source_type"),
            dependency.get("target"),
            dependency.get("target_type"),
            dependency.get("relationship"),
            dependency.get("destination")
        )

        if key not in dependency_keys:
            result["dependencies"].append(dependency)
            dependency_keys.add(key)

    for instance in ec2_instances:
        upsert_resource(dict(instance))

        instance_id = instance["id"]
        vpc_id = instance.get("vpc_id")
        subnet_id = instance.get("subnet_id")

        if vpc_id:
            add_dependency({
                "source": instance_id,
                "source_type": "EC2Instance",
                "target": vpc_id,
                "target_type": "VPC",
                "relationship": "belongs_to"
            })

        if subnet_id:
            add_dependency({
                "source": instance_id,
                "source_type": "EC2Instance",
                "target": subnet_id,
                "target_type": "Subnet",
                "relationship": "deployed_in"
            })

        for interface in instance.get("network_interfaces", []):
            interface_id = interface.get("id")

            if not interface_id:
                continue

            upsert_resource({
                "type": "NetworkInterface",
                "id": interface_id,
                "vpc_id": vpc_id,
                "subnet_id": interface.get("subnet_id"),
                "private_ip": interface.get("private_ip"),
                "public_ip": interface.get("public_ip"),
                "status": "discovered"
            })

            add_dependency({
                "source": instance_id,
                "source_type": "EC2Instance",
                "target": interface_id,
                "target_type": "NetworkInterface",
                "relationship": "uses"
            })

            for group_id in interface.get("security_group_ids", []):
                add_dependency({
                    "source": group_id,
                    "source_type": "SecurityGroup",
                    "target": interface_id,
                    "target_type": "NetworkInterface",
                    "relationship": "attached_to"
                })

    for bucket in s3_buckets:
        upsert_resource(dict(bucket))

    return result
