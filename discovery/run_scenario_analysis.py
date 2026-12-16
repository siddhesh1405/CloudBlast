"""Run a hypothetical scenario against a saved graph; never calls AWS."""
import argparse
import json
from pathlib import Path

from dependency_graph import analyze_scenario, DEFAULT_MAX_IMPACT_DEPTH, MAX_IMPACT_DEPTH


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _extract_graph(report):
    if isinstance(report.get("dependency_map"), dict):
        return report["dependency_map"]
    regions = report.get("regions", [])
    if regions and isinstance(regions[0].get("dependency_map"), dict):
        return regions[0]["dependency_map"]
    raise ValueError("Report does not contain a dependency_map.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", required=True, help="JSON scenario file (schema version 1)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--graph", help="Dependency-map JSON file")
    source.add_argument("--report", help="Saved CloudBlast report containing a dependency map")
    parser.add_argument("--output", default="monitoring/reports/scenarios/latest_scenario_analysis.json")
    parser.add_argument("--max-impact-depth", type=int, default=DEFAULT_MAX_IMPACT_DEPTH,
                        choices=range(1, MAX_IMPACT_DEPTH + 1),
                        help=f"Bounded traversal depth (1-{MAX_IMPACT_DEPTH}, default {DEFAULT_MAX_IMPACT_DEPTH})")
    args = parser.parse_args()

    scenario = _read(args.scenario)
    if args.graph:
        graph = _read(args.graph)
        scenario["synthetic"] = True
        graph_origin = "synthetic_graph_file"
    else:
        graph = _extract_graph(_read(args.report))
        scenario["synthetic"] = False
        graph_origin = "saved_cloudblast_report"
    result = analyze_scenario(graph, scenario, max_depth=args.max_impact_depth)
    result["input_graph_path"] = str(Path(args.graph or args.report).resolve())
    result["input_graph_origin"] = graph_origin
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output)
    print(f"Scenario analysis written: {output}")
    print("AWS API calls: none; AWS modifications: none; confirmed impact: none")


if __name__ == "__main__":
    main()
