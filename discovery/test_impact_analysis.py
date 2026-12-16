
import unittest

from resource_discovery import analyse_resource_impact


class TestImpactAnalysis(unittest.TestCase):

    def setUp(self):
        self.dependency_map = {
            "resources": [
                {"id": "vpc-1", "type": "VPC"},
                {"id": "subnet-1", "type": "Subnet"},
                {"id": "igw-1", "type": "InternetGateway"},
                {"id": "rtb-1", "type": "RouteTable"},
                {"id": "sg-1", "type": "SecurityGroup"},
                {"id": "sg-2", "type": "SecurityGroup"}
            ],
            "dependencies": [
                {
                    "source": "subnet-1",
                    "source_type": "Subnet",
                    "target": "vpc-1",
                    "target_type": "VPC",
                    "relationship": "belongs_to"
                },
                {
                    "source": "igw-1",
                    "source_type": "InternetGateway",
                    "target": "vpc-1",
                    "target_type": "VPC",
                    "relationship": "attached_to"
                },
                {
                    "source": "rtb-1",
                    "source_type": "RouteTable",
                    "target": "subnet-1",
                    "target_type": "Subnet",
                    "relationship": "associated_with"
                },
                {
                    "source": "rtb-1",
                    "source_type": "RouteTable",
                    "target": "igw-1",
                    "target_type": "InternetGateway",
                    "relationship": "routes_to"
                },
                {
                    "source": "sg-1",
                    "source_type": "SecurityGroup",
                    "target": "vpc-1",
                    "target_type": "VPC",
                    "relationship": "belongs_to"
                },
                {
                    "source": "sg-2",
                    "source_type": "SecurityGroup",
                    "target": "vpc-1",
                    "target_type": "VPC",
                    "relationship": "belongs_to"
                }
            ]
        }

    def test_vpc_impact(self):
        results = analyse_resource_impact(
            self.dependency_map, "vpc-1"
        )
        ids = {r["resource_id"] for r in results}

        self.assertEqual(
            ids, {"subnet-1", "igw-1", "sg-1", "sg-2"}
        )

    def test_internet_gateway_impact(self):
        results = analyse_resource_impact(
            self.dependency_map, "igw-1"
        )
        ids = {r["resource_id"] for r in results}

        self.assertEqual(ids, {"rtb-1", "subnet-1"})

    def test_route_table_impact(self):
        results = analyse_resource_impact(
            self.dependency_map, "rtb-1"
        )
        ids = {r["resource_id"] for r in results}

        self.assertEqual(ids, {"subnet-1"})

    def test_subnet_impact(self):
        results = analyse_resource_impact(
            self.dependency_map, "subnet-1"
        )
        ids = {r["resource_id"] for r in results}

        self.assertEqual(ids, {"rtb-1"})

    def test_invalid_resource(self):
        with self.assertRaises(ValueError):
            analyse_resource_impact(
                self.dependency_map, "invalid-id"
            )

    def test_no_duplicate_resources(self):
        results = analyse_resource_impact(
            self.dependency_map, "vpc-1"
        )
        ids = [r["resource_id"] for r in results]

        self.assertEqual(len(ids), len(set(ids)))
def test_vpc_impact_includes_network_interfaces_through_security_groups():
    dependency_map = {
        "resources": [
            {"id": "vpc-1", "type": "VPC"},
            {"id": "sg-1", "type": "SecurityGroup"},
            {"id": "eni-1", "type": "NetworkInterface"}
        ],
        "dependencies": [
            {
                "source": "sg-1",
                "source_type": "SecurityGroup",
                "target": "vpc-1",
                "target_type": "VPC",
                "relationship": "belongs_to"
            },
            {
                "source": "sg-1",
                "source_type": "SecurityGroup",
                "target": "eni-1",
                "target_type": "NetworkInterface",
                "relationship": "attached_to"
            }
        ]
    }

    results = analyse_resource_impact(dependency_map, "vpc-1")
    ids = {result["resource_id"] for result in results}

    assert ids == {"sg-1", "eni-1"}

if __name__ == "__main__":
    unittest.main(verbosity=2)
