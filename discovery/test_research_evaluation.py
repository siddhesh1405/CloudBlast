import json
import tempfile
import unittest
from pathlib import Path

from evaluation.impact_evaluator import run_impact_evaluation
from evaluation.live_evidence_audit import audit_live_report, audit_report_file


class TestResearchEvaluation(unittest.TestCase):
    def test_paired_comparison_reports_delta_and_reproducibility_hash(self):
        first = run_impact_evaluation()
        second = run_impact_evaluation()
        measurements = first["research_question_measurements"]
        self.assertEqual(first["reproducibility"]["dataset_sha256"], second["reproducibility"]["dataset_sha256"])
        self.assertEqual(len(measurements["scenario_level_comparisons"]), first["root_evaluation_count"])
        self.assertAlmostEqual(measurements["recall_delta_dependency_aware_minus_baseline"],
            measurements["dependency_aware_resource_metrics"]["recall"] -
            measurements["direct_neighbour_baseline_resource_metrics"]["recall"])
        self.assertGreater(measurements["indirect_candidate_resource_count"], 0)

    def test_live_audit_summarizes_provenance_and_completeness(self):
        report = {"generated_at":"2026-01-01T00:00:00Z", "collection_status":"complete",
            "collection_errors":[], "regions":[{"inventory":{"region":"eu-north-1",
                "vpcs":[{"VpcId":"vpc-1"}], "subnets":[{"SubnetId":"subnet-1"}], "collection_errors":[]},
                "dependency_map":{"dependencies":[
                    {"source":"vpc-1","target":"subnet-1","confidence":"observed_configuration","evidence_source":"DescribeSubnets"},
                    {"source":"rt-1","target":"subnet-1","confidence":"derived"}]},
                "detection":{"findings":[{"finding_id":"F-1"}]}, "monitoring":{"collection_errors":[]}}]}
        audit = audit_live_report(report)
        self.assertTrue(audit["complete_for_reported_scope"])
        self.assertEqual(audit["totals"]["resource_count"], 2)
        self.assertEqual(audit["totals"]["relationship_count"], 2)
        self.assertEqual(audit["relationship_evidence_classes"]["observed_configuration"], 1)
        self.assertEqual(audit["relationship_evidence_classes"]["derived"], 1)
        self.assertIn("DescribeSubnets", audit["evidence_sources"])
        self.assertEqual(audit["evidence_class"], "observed_aws_control_plane_report")

    def test_live_audit_marks_partial_collection_and_report_file_hash(self):
        report = {"collection_status":"partial", "collection_errors":[{"operation":"Describe"}],
            "regions":[{"inventory":{"region":"eu-north-1", "collection_status":"partial",
                "resources":[], "collection_errors":[{"operation":"Describe"}]}, "dependency_map":{},
                "detection":{"findings":[]}, "monitoring":{"collection_errors":[]}}]}
        audit = audit_live_report(report)
        self.assertFalse(audit["complete_for_reported_scope"])
        self.assertGreater(audit["totals"]["collection_error_count"], 0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            self.assertTrue(audit_report_file(path)["source_report_sha256"])


if __name__ == "__main__":
    unittest.main()
