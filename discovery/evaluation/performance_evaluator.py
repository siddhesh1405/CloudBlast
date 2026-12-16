"""Synthetic scaling benchmarks for the complete offline CloudBlast pipeline."""
from datetime import datetime, timezone
from statistics import median
from time import perf_counter
import tracemalloc

from evaluation.integration_dataset import build_scalability_map
from evaluation.integration_evaluator import _run_pipeline, _check_pipeline_integrity

SCHEMA_VERSION = 1
DEFAULT_SIZES = (10, 50, 100, 200)


def run_performance_evaluation(sizes=None, repeats=3):
    sizes = list(DEFAULT_SIZES if sizes is None else sizes)
    if not sizes or any(not isinstance(size, int) or size < 1 for size in sizes):
        raise ValueError("sizes must contain positive integers.")
    if not isinstance(repeats, int) or repeats < 1:
        raise ValueError("repeats must be a positive integer.")

    results = []
    for size in sizes:
        dependency_map = build_scalability_map(size)
        stage_samples = {
            "detection_seconds": [],
            "diagnosis_seconds": [],
            "recovery_decision_seconds": [],
            "total_seconds": [],
        }
        peak_memory_samples = []
        counts = None

        for _ in range(repeats):
            tracemalloc.start()
            detection, diagnosis, recovery, timings = _run_pipeline(dependency_map)
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            _check_pipeline_integrity(dependency_map, detection, diagnosis, recovery)
            for key in stage_samples:
                stage_samples[key].append(timings[key])
            peak_memory_samples.append(peak_bytes)
            counts = {
                "resource_count": len(dependency_map["resources"]),
                "dependency_count": len(dependency_map["dependencies"]),
                "finding_count": len(detection["findings"]),
                "diagnosis_count": diagnosis["diagnosis_count"],
                "recovery_decision_count": recovery["summary"]["total_decisions"],
            }

        results.append({
            "graph_size": size,
            "repeats": repeats,
            **counts,
            "median_stage_timings_seconds": {
                key: round(median(values), 8)
                for key, values in stage_samples.items()
            },
            "median_peak_traced_memory_bytes": int(median(peak_memory_samples)),
            "max_peak_traced_memory_bytes": max(peak_memory_samples),
            "integrity_checks_passed": True,
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": "CloudBlast Synthetic Pipeline Performance Evaluator",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "synthetic_offline_microbenchmark",
        "aws_api_calls": False,
        "aws_modifications": False,
        "self_healing_execution": False,
        "repeats_per_size": repeats,
        "graph_sizes": sizes,
        "benchmarks": results,
        "interpretation_notes": [
            "Timings are measured in the local Python process and exclude AWS network latency.",
            "Synthetic graphs use S3Bucket resources with a directed depends_on chain.",
            "Memory values are Python tracemalloc measurements, not total process RSS.",
            "Results are hardware, Python-version and workload dependent; no universal SLA is implied.",
            "The benchmark measures discovery-independent detection, diagnosis and recovery-decision processing.",
        ],
    }
