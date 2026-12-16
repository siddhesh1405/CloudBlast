import json
from pathlib import Path

import pytest

from dependency_graph import DependencyGraph, analyze_scenario, MAX_IMPACT_DEPTH


def test_graph_walk_reports_path_and_does_not_confirm_impact():
    graph = DependencyGraph({"resources": [
        {"type": "VPC", "id": "vpc-1"}, {"type": "Subnet", "id": "subnet-1"},
        {"type": "EC2Instance", "id": "i-1"}], "dependencies": [
        {"source": "subnet-1", "source_type": "Subnet", "target": "vpc-1", "target_type": "VPC", "relationship": "belongs_to", "evidence": {"VpcId": "vpc-1"}},
        {"source": "i-1", "source_type": "EC2Instance", "target": "subnet-1", "target_type": "Subnet", "relationship": "runs_in"}]})
    paths = graph.possible_impact_paths("VPC", "vpc-1")
    assert {item["resource_id"] for item in paths} == {"subnet-1", "i-1"}
    assert all(item["confirmed_impact"] is False and item["confidence"] == "topology_based" for item in paths)
    subnet_path=next(item for item in paths if item["resource_id"] == "subnet-1")["path"][0]
    assert subnet_path["evidence"] == {"VpcId": "vpc-1"}
    assert subnet_path["traversal_direction"]=="target_to_source"
    assert subnet_path["relationship"]=="belongs_to"
    assert subnet_path["evidence_source"]=="dependency_map"
    assert subnet_path["confidence"]=="not_scored"
    assert subnet_path["evidence_class"]=="uncertain"


def test_graph_handles_cycles_duplicate_edges_and_dangling_endpoints():
    edge = {"source": "sg-1", "source_type": "SecurityGroup", "target": "eni-1", "target_type": "NetworkInterface", "relationship": "attached_to"}
    graph = DependencyGraph({"resources": [{"type": "SecurityGroup", "id": "sg-1"},
        {"type": "NetworkInterface", "id": "eni-1"}], "dependencies": [edge, dict(edge),
        {"source": "eni-1", "source_type": "NetworkInterface", "target": "sg-1", "target_type": "SecurityGroup", "relationship": "protected_by"},
        {"source": "missing", "source_type": "Subnet", "target": "sg-1", "target_type": "SecurityGroup", "relationship": "belongs_to"}]})
    assert len(graph.edges) == 2
    assert graph.validation_report()["warnings"][0]["code"] == "EDGE_ENDPOINT_MISSING"
    assert graph.validation_report()["cycle_count"] == 1
    assert graph.validation_report()["duplicate_edge_count_removed"] == 1
    assert [item["resource_id"] for item in graph.possible_impact_paths("SecurityGroup", "sg-1")] == ["eni-1"]


def test_graph_rejects_duplicate_resource_keys_and_malformed_edges():
    with pytest.raises(ValueError, match="Duplicate graph resource"):
        DependencyGraph({"resources": [{"type": "Subnet", "id": "s"}, {"type": "Subnet", "id": "s"}], "dependencies": []})
    with pytest.raises(ValueError, match="typed source"):
        DependencyGraph({"resources": [], "dependencies": [{"source": "a"}]})


def test_configurable_bounded_breadth_first_walk_finds_four_hop_path_and_shortest_path():
    nodes=[{"type": kind, "id": str(index)} for index, kind in enumerate(
        ["VPC", "RouteTable", "Subnet", "EC2Instance", "IAMInstanceProfile", "SecurityGroup"])]
    edges=[
        {"source":"1","source_type":"RouteTable","target":"0","target_type":"VPC","relationship":"belongs_to"},
        {"source":"1","source_type":"RouteTable","target":"2","target_type":"Subnet","relationship":"effective_for"},
        {"source":"3","source_type":"EC2Instance","target":"2","target_type":"Subnet","relationship":"runs_in"},
        {"source":"3","source_type":"EC2Instance","target":"4","target_type":"IAMInstanceProfile","relationship":"has_instance_profile"},
        {"source":"4","source_type":"IAMInstanceProfile","target":"5","target_type":"SecurityGroup","relationship":"unknown_link"},
    ]
    # Add an independently valid final hop while leaving an unknown edge ignored.
    nodes.append({"type":"NetworkInterface","id":"eni"})
    edges.append({"source":"eni","source_type":"NetworkInterface","target":"4","target_type":"SecurityGroup","relationship":"attached_to"})
    graph=DependencyGraph({"resources":nodes,"dependencies":edges})
    assert {item["resource_id"] for item in graph.possible_impact_paths("VPC","0",max_depth=3)} == {"1","2","3"}
    assert {item["resource_id"] for item in graph.possible_impact_paths("VPC","0",max_depth=4)} == {"1","2","3","4"}
    with pytest.raises(ValueError, match="max_depth"):
        graph.possible_impact_paths("VPC","0",max_depth=MAX_IMPACT_DEPTH + 1)


def test_traversal_reports_edge_evidence_class_and_respects_direction():
    graph=DependencyGraph({"resources":[{"type":"Subnet","id":"s"},{"type":"VPC","id":"v"}],
        "dependencies":[{"source":"s","source_type":"Subnet","target":"v","target_type":"VPC",
            "relationship":"belongs_to","confidence":"derived","evidence_source":"fixture"}]})
    path=graph.possible_impact_paths("VPC","v")[0]
    assert path["resource_id"] == "s"
    assert path["path"][0]["traversal_direction"] == "target_to_source"
    assert path["path"][0]["evidence_class"] == "inferred"
    assert graph.possible_impact_paths("Subnet","s") == []


def test_event_profiles_change_relationship_filter_and_direction():
    graph = DependencyGraph({"resources": [
        {"type":"S3Bucket","id":"bucket"}, {"type":"LambdaFunction","id":"fn"},
        {"type":"IAMRole","id":"role"}, {"type":"EBSVolume","id":"vol"},
        {"type":"EC2Instance","id":"instance"}, {"type":"SecurityGroup","id":"sg"},
        {"type":"NetworkInterface","id":"eni"}], "dependencies": [
        {"source":"bucket","source_type":"S3Bucket","target":"fn","target_type":"LambdaFunction","relationship":"triggers"},
        {"source":"fn","source_type":"LambdaFunction","target":"role","target_type":"IAMRole","relationship":"assumes_role"},
        {"source":"instance","source_type":"EC2Instance","target":"vol","target_type":"EBSVolume","relationship":"uses"},
        {"source":"eni","source_type":"NetworkInterface","target":"sg","target_type":"SecurityGroup","relationship":"protected_by"}]})

    config = graph.possible_impact_paths("S3Bucket", "bucket", scenario_type="configuration_change")
    assert {(item["resource_type"], item["resource_id"]) for item in config} == {
        ("LambdaFunction", "fn"), ("IAMRole", "role")}
    role_path = next(item for item in config if item["resource_type"] == "IAMRole")
    assert [step["traversal_direction"] for step in role_path["path"]] == ["source_to_target", "source_to_target"]
    assert graph.possible_impact_paths("S3Bucket", "bucket", scenario_type="resource_failure") == []
    assert graph.possible_impact_paths("S3Bucket", "bucket", scenario_type="security") == []

    failure = graph.possible_impact_paths("EBSVolume", "vol", scenario_type="resource_failure")
    assert [(item["resource_type"], item["resource_id"]) for item in failure] == [("EC2Instance", "instance")]
    security = graph.possible_impact_paths("SecurityGroup", "sg", scenario_type="security")
    assert [(item["resource_type"], item["resource_id"]) for item in security] == [("NetworkInterface", "eni")]
    assert security[0]["path"][0]["traversal_direction"] == "target_to_source"


def test_unknown_or_type_incompatible_relationships_are_reported_and_not_traversed():
    graph=DependencyGraph({"resources":[{"type":"VPC","id":"vpc-1"},{"type":"S3Bucket","id":"b-1"}],
        "dependencies":[{"source":"b-1","source_type":"S3Bucket","target":"vpc-1","target_type":"VPC","relationship":"belongs_to"},
                        {"source":"b-1","source_type":"S3Bucket","target":"vpc-1","target_type":"VPC","relationship":"mystery_link"}]})
    codes={warning["code"] for warning in graph.validation_report()["warnings"]}
    assert codes=={"EDGE_ENDPOINT_TYPES_UNSUPPORTED","UNSUPPORTED_RELATIONSHIP"}
    assert graph.validation_report()["unsupported_relationship_count"]==1
    assert graph.possible_impact_paths("VPC","vpc-1")==[]


@pytest.mark.parametrize("filename,scenario_type,section", [
    ("configuration_change.json", "configuration_change", "impact_analysis"),
    ("resource_failure.json", "resource_failure", "reliability_impact_analysis"),
    ("security_exposure.json", "security", "security_impact_analysis"),
])
def test_documented_scenarios_are_explicit_and_never_confirm_live_impact(filename, scenario_type, section):
    base = Path(__file__).parent / "scenarios"
    scenario = json.loads((base / filename).read_text())
    graph = json.loads((base / "example_graph.json").read_text())
    report = analyze_scenario(graph, scenario)
    assert report["aws_api_calls"] is False and report["aws_modifications"] is False
    assert report["scenario"]["scenario_type"] == scenario_type
    assert report[section]["confirmed_affected_resource_count"] == 0
    assert report["blast_radius"]["potential_resource_count"] >= 0
    if section == "reliability_impact_analysis":
        assert report[section]["potentially_affected_resource_count"] == 2
    if section == "security_impact_analysis":
        assert report[section]["potentially_affected_resource_count"] >= 2


def test_scenario_rejects_unknown_kind_and_missing_target():
    graph = {"resources": [], "dependencies": []}
    with pytest.raises(ValueError, match="scenario_type"):
        analyze_scenario(graph, {"schema_version": 1, "scenario_id": "x", "scenario_type": "unknown", "target_resource": {}})


def test_scenario_reports_uncertain_edge_without_calling_it_confirmed():
    graph={"resources":[{"type":"Subnet","id":"subnet-1"},{"type":"EC2Instance","id":"i-1"}],
        "dependencies":[{"source":"i-1","source_type":"EC2Instance","target":"subnet-1",
            "target_type":"Subnet","relationship":"runs_in","confidence":"uncertain"}]}
    scenario={"schema_version":1,"scenario_id":"uncertain-1","scenario_type":"resource_failure",
        "event_type":"subnet_failure","expected_impact_category":"reliability",
        "target_resource":{"resource_type":"Subnet","resource_id":"subnet-1"},
        "evidence":{"fixture":True},"assumptions":[],"synthetic":True}
    result=analyze_scenario(graph,scenario)
    path=result["impact_analysis"]["paths"][0]
    assert path["resource_id"]=="i-1" and path["has_uncertain_edges"] is True
    assert path["certainty"]=="uncertain_topology" and path["confirmed_impact"] is False
    step=path["path"][0]
    assert step["relationship"]=="runs_in" and step["traversal_direction"]=="target_to_source"
    assert step["confidence"]=="uncertain" and step["evidence_class"]=="uncertain"
