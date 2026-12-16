"""Run CloudBlast root-cause analysis using saved JSON reports."""

import json
from pathlib import Path

from diagnosis.root_cause_analyzer import (
    analyse_root_causes,
    save_diagnosis_report
)


BASE_DIR = Path(__file__).resolve().parent

DEPENDENCY_MAP_PATH = BASE_DIR / "dependency_map.json"

DETECTION_REPORT_PATH = (
    BASE_DIR
    / "monitoring"
    / "reports"
    / "latest_detection_report.json"
)

DIAGNOSIS_REPORT_PATH = (
    BASE_DIR
    / "monitoring"
    / "reports"
    / "latest_diagnosis_report.json"
)


def load_json(path):
    if not path.exists():
        raise FileNotFoundError(f"Required input file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def main():
    print("\nCloudBlast - Root Cause Analysis")
    print("Mode: READ ONLY")
    print("\nLoading dependency map and detection report...")

    dependency_map = load_json(DEPENDENCY_MAP_PATH)
    detection_report = load_json(DETECTION_REPORT_PATH)

    diagnosis_report = analyse_root_causes(
        dependency_map,
        detection_report
    )

    save_diagnosis_report(
        diagnosis_report,
        DIAGNOSIS_REPORT_PATH
    )

    print("\nDiagnosis completed.")
    print(
        f"Source findings: "
        f"{diagnosis_report['source_finding_count']}"
    )
    print(
        f"Diagnosis candidates: "
        f"{diagnosis_report['diagnosis_count']}"
    )

    for diagnosis in diagnosis_report["diagnoses"]:
        print("\n----------------------------------------")
        print(f"Diagnosis: {diagnosis['diagnosis_id']}")
        print(f"Title: {diagnosis['title']}")
        print(f"Severity: {diagnosis['highest_severity']}")
        print(
            "Primary candidate: "
            f"{diagnosis['primary_candidate']['resource_type']} "
            f"{diagnosis['primary_candidate']['resource_id']}"
        )
        print(
            f"Confidence: {diagnosis['confidence']['level']}"
        )
        print(
            f"Related resources: "
            f"{len(diagnosis['related_resources'])}"
        )

        print("Evidence:")
        for evidence in diagnosis["evidence"]:
            print(
                f"  - {evidence['code']}: "
                f"{evidence['title']}"
            )

        print("Recommendations:")
        for recommendation in diagnosis["recommendations"]:
            print(f"  - {recommendation}")

    print("\nDiagnosis report saved to:")
    print(DIAGNOSIS_REPORT_PATH)


if __name__ == "__main__":
    main()