import unittest

from evaluation.impact_dataset import build_impact_scenarios
from evaluation.impact_evaluator import run_impact_evaluation


class TestImpactEvaluation(unittest.TestCase):
    def test_dataset_has_unique_scenario_ids(self):
        scenarios = build_impact_scenarios()
        ids = [item["scenario_id"] for item in scenarios]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(scenarios), 10)

    def test_all_labelled_root_ids_have_expected_sets(self):
        for scenario in build_impact_scenarios():
            self.assertEqual(
                set(scenario["root_resource_ids"]),
                set(scenario["expected_impacts"]),
            )
            self.assertTrue(scenario["synthetic"])
            self.assertIn(scenario["scenario_type"], {"configuration_change", "resource_failure", "security"})
            self.assertEqual(set(scenario["root_resource_ids"]), set(scenario["expected_paths"]))
            self.assertFalse(scenario["evidence"]["live_observation"])

    def test_graph_path_engine_matches_independently_authored_ground_truth(self):
        report = run_impact_evaluation()
        metrics = report["metrics"]
        self.assertEqual(metrics["resource_micro"]["false_positive"], 0)
        self.assertEqual(metrics["resource_micro"]["false_negative"], 0)
        self.assertEqual(metrics["path_micro"]["false_positive"], 0)
        self.assertEqual(metrics["path_micro"]["false_negative"], 0)
        self.assertEqual(metrics["path_exact_match_rate"], 1.0)
        self.assertIn("separately authored", report["dataset"]["ground_truth_basis"])
        assert report["zero_denominator_convention"]

    def test_direct_neighbour_baseline_is_reported_separately(self):
        report = run_impact_evaluation()
        self.assertIn("direct_neighbour_baseline_micro", report["metrics"])
        self.assertIn("resource_exact_match_rate", report["metrics"])

    def test_multilevel_paths_include_indirect_resources(self):
        report = run_impact_evaluation()
        vpc = next(item for item in report["scenario_results"]
                   if item["scenario_id"] == "IMPACT-01-VPC-MULTI-LEVEL")
        root = vpc["root_results"][0]
        self.assertEqual(
            set(root["observed_impact_resource_ids"]),
            {"subnet-1", "sg-1", "eni-1"},
        )
        self.assertGreater(root["path_based_indirect_resource_count"], 0)

    def test_simultaneous_roots_are_evaluated_independently(self):
        report = run_impact_evaluation()
        case = next(item for item in report["scenario_results"]
                    if item["scenario_id"] == "IMPACT-09-SIMULTANEOUS-ROOTS")
        self.assertEqual(case["root_count"], 2)
        self.assertEqual(case["exact_resource_matches"], 2)
        self.assertEqual(case["exact_path_matches"], 2)

    def test_uncertain_scenario_edge_is_reported_as_uncertain_topology(self):
        report = run_impact_evaluation()
        case = next(item for item in report["scenario_results"]
                    if item["scenario_id"] == "IMPACT-12-CYCLE-DUPLICATE-UNCERTAIN")
        root = case["root_results"][0]
        uncertain = next(path for path in root["uncertain_observed_paths"] if path["resource_id"] == "i-12")
        self.assertTrue(uncertain["has_uncertain_edges"])
        self.assertEqual(uncertain["certainty"], "uncertain_topology")
        self.assertEqual(case["graph_validation"]["duplicate_edge_count_removed"], 1)
        self.assertGreaterEqual(case["graph_validation"]["cycle_count"], 1)
        self.assertEqual(case["graph_validation"]["uncertain_edge_count"], 1)
        self.assertTrue(any(item["code"] == "EDGE_ENDPOINT_MISSING" for item in case["graph_validation"]["warnings"]))

    def test_evaluator_reports_false_positive_when_label_excludes_engine_path(self):
        scenarios = build_impact_scenarios()
        case = next(item for item in scenarios if item["scenario_id"] == "IMPACT-03-ROUTE-TABLE-TO-SUBNET")
        case["expected_paths"]["rt-2"] = []
        case["expected_impacts"]["rt-2"] = []
        report = run_impact_evaluation([case])
        root = report["scenario_results"][0]["root_results"][0]
        self.assertEqual(root["resource_metrics"]["false_positive"], 1)
        self.assertEqual(root["path_metrics"]["false_positive"], 1)
        self.assertEqual(root["false_positive_resource_ids"], ["subnet-2"])

    def test_evaluator_reports_false_negative_when_expected_direction_is_unsupported(self):
        case={"scenario_id":"CUSTOM-EXPECTED-UNSUPPORTED-DIRECTION","synthetic":True,
            "scenario_type":"resource_failure","event_type":"instance_failure",
            "target_resources":[{"resource_type":"EC2Instance","resource_id":"i-x"}],
            "assumptions":["Test deliberately expects a direction the engine does not support."],
            "dependency_map":{"resources":[{"type":"EC2Instance","id":"i-x"},{"type":"SecurityGroup","id":"sg-x"}],
                "dependencies":[{"source":"i-x","source_type":"EC2Instance","target":"sg-x","target_type":"SecurityGroup","relationship":"protected_by"}]},
            "root_resource_ids":["i-x"],
            "expected_paths":{"i-x":[{"target_resource_type":"SecurityGroup","target_resource_id":"sg-x",
                "resource_path":[{"resource_type":"EC2Instance","resource_id":"i-x"},{"resource_type":"SecurityGroup","resource_id":"sg-x"}],
                "steps":[{"relationship":"protected_by","direction":"source_to_target"}]}]},
            "expected_impacts":{"i-x":["sg-x"]},"tags":["negative-engine-case"]}
        report = run_impact_evaluation([case])
        root = report["scenario_results"][0]["root_results"][0]
        self.assertEqual(root["resource_metrics"]["false_negative"], 1)
        self.assertEqual(root["path_metrics"]["false_negative"], 1)
        self.assertEqual(root["false_negative_resource_ids"], ["sg-x"])

    def test_evaluator_rejects_expected_path_not_present_in_fixture(self):
        scenarios = build_impact_scenarios()
        case = next(item for item in scenarios if item["scenario_id"] == "IMPACT-03-ROUTE-TABLE-TO-SUBNET")
        case["dependency_map"]["dependencies"] = []
        with self.assertRaisesRegex(ValueError, "not supported by its declared fixture edge"):
            run_impact_evaluation([case])

    def test_negative_scenarios_have_zero_expected_and_observed_impacts(self):
        report = run_impact_evaluation()
        for scenario_id in ("IMPACT-10-DISCONNECTED-RESOURCES", "IMPACT-11-UNSUPPORTED-RESOURCE-TYPE"):
            case = next(item for item in report["scenario_results"] if item["scenario_id"] == scenario_id)
            root = case["root_results"][0]
            self.assertEqual(root["expected_impact_resource_ids"], [])
            self.assertEqual(root["observed_impact_resource_ids"], [])
            self.assertEqual(root["expected_paths"], [])
            self.assertEqual(root["observed_paths"], [])

    def test_disconnected_and_unsupported_resources_have_no_impact(self):
        report = run_impact_evaluation()
        for scenario_id in ("IMPACT-10-DISCONNECTED-RESOURCES",
                            "IMPACT-11-UNSUPPORTED-RESOURCE-TYPE"):
            case = next(item for item in report["scenario_results"]
                        if item["scenario_id"] == scenario_id)
            self.assertEqual(case["root_results"][0]["observed_impact_resource_ids"], [])

    def test_no_aws_or_self_healing_operations(self):
        report = run_impact_evaluation()
        self.assertFalse(report["aws_api_calls"])
        self.assertFalse(report["aws_modifications"])
        self.assertFalse(report["self_healing_executed"])

    def test_empty_dataset_is_rejected(self):
        with self.assertRaises(ValueError):
            run_impact_evaluation([])

    def test_duplicate_scenario_ids_are_rejected(self):
        scenarios = build_impact_scenarios()
        scenarios.append(scenarios[0])
        with self.assertRaises(ValueError):
            run_impact_evaluation(scenarios)

    def test_mismatched_root_ground_truth_is_rejected(self):
        scenarios = build_impact_scenarios()
        scenarios[0]["expected_impacts"] = {}
        with self.assertRaises(ValueError):
            run_impact_evaluation(scenarios)


if __name__ == "__main__":
    unittest.main(verbosity=2)
