"""Generate recovery proposals from the latest diagnosis report."""

import json
from pathlib import Path

from recovery.recovery_decision_engine import (
    generate_recovery_decisions,
    save_recovery_decisions
)


BASE_DIR = Path(__file__).resolve().parent

DIAGNOSIS_REPORT_PATH = (
    BASE_DIR
    / "monitoring"
    / "reports"
    / "latest_diagnosis_report.json"
)

RECOVERY_REPORT_PATH = (
    BASE_DIR
    / "monitoring"
    / "reports"
    / "latest_recovery_decisions.json"
)


def load_json(path):
    if not path.exists():
        raise FileNotFoundError(
            f"Required input file not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def main():
    print("\nCloudBlast - Recovery Decision Engine")
    print("Mode: RECOMMENDATION ONLY")

    diagnosis_report = load_json(DIAGNOSIS_REPORT_PATH)

    decision_report = generate_recovery_decisions(
        diagnosis_report
    )

    save_recovery_decisions(
        decision_report,
        RECOVERY_REPORT_PATH
    )

    print("\nRecovery decision summary:")
    print(json.dumps(decision_report["summary"], indent=4))

    for decision in decision_report["decisions"]:
        print("\n----------------------------------------")
        print(f"Decision ID: {decision['decision_id']}")
        print(f"Finding: {decision['finding_code']}")
        print(f"Status: {decision['status']}")
        print(f"Risk: {decision['risk']}")

        if decision["action"]:
            print(f"Action: {decision['action']['title']}")
            print("Preconditions:")

            for condition in decision["action"]["preconditions"]:
                print(f"  - {condition}")

        print(
            "Approval: "
            f"{decision['approval']['decision']}"
        )
        print(
            "Execution enabled: "
            f"{decision['approval']['execution_enabled']}"
        )

    print("\nRecovery decision report saved to:")
    print(RECOVERY_REPORT_PATH)


if __name__ == "__main__":
    main()