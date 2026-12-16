"""Local dashboard server with optional bounded-interval read-only scans."""
import argparse
import json
import math
import re
import threading
import time
import uuid
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from run_live_pipeline import build_live_report, write_report
from scan_pdf import build_scan_pdf


def _non_negative_threshold(value):
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("threshold must be a non-negative number") from exc
    if not math.isfinite(parsed) or parsed < 0:
        raise argparse.ArgumentTypeError("threshold must be a finite non-negative number")
    return parsed


SCAN_STATE = {"mode": "live_read_only", "status": "idle", "last_started_at": None,
              "last_completed_at": None, "last_collection_status": None, "message": "Showing the saved scan report."}
SCAN_STATE_LOCK = threading.Lock()
AWS_OPERATION_LOCK = threading.Lock()


def _archive_report(report, archive_dir):
    archive_dir.mkdir(parents=True, exist_ok=True)
    stamp = re.sub(r"[^0-9A-Za-zTZ_-]", "-", str(report.get("generated_at") or time.time()))
    report_id = f"{stamp}-{uuid.uuid4().hex[:6]}"
    path = archive_dir / f"{report_id}.json"
    write_report(report, path)
    return report_id


def _report_has_complete_collection(report):
    if report.get("collection_status") != "complete" or report.get("collection_errors"):
        return False
    for region in report.get("regions", []):
        if (region.get("inventory", {}).get("collection_status") != "complete"
                or region.get("inventory", {}).get("collection_errors")
                or (region.get("monitoring") or {}).get("collection_errors")):
            return False
    coverage = report.get("scope_coverage") or {}
    if any(item.get("selected") and item.get("status") != "complete"
           for item in coverage.values() if isinstance(item, dict)):
        return False
    return True


def _retain_findings_when_collection_is_partial(report, report_path):
    """Keep prior findings visible until a complete scan confirms they cleared."""
    try:
        previous = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return report
    complete = _report_has_complete_collection(report)
    old_regions = {item.get("inventory", {}).get("region"): item for item in previous.get("regions", [])}
    current_regions = {item.get("inventory", {}).get("region"): item for item in report.get("regions", [])}
    retained_count = 0
    for region_name, old_region in old_regions.items():
        if old_region.get("synthetic"):
            continue
        if not region_name:
            continue
        current = current_regions.get(region_name)
        if current is None:
            if complete:
                continue
            current = {"inventory":{"region":region_name,"collection_status":"incomplete",
                "collection_errors":[{"operation":"Region scan","reason":"Region was not included in this partial scan; prior findings are retained."}]},
                "dependency_map":{"resources":[],"dependencies":[]},"detection":{"findings":[]},"monitoring":{"signals":[]}}
            report.setdefault("regions", []).append(current)
            current_regions[region_name] = current
        current_findings = current.setdefault("detection", {}).setdefault("findings", [])
        present_ids = {item.get("finding_id") for item in current_findings}
        for finding in old_region.get("detection", {}).get("findings", []):
            finding_id = finding.get("finding_id")
            if not finding_id or finding_id in present_ids:
                continue

            # DescribeVolumes can intermittently return an empty list without
            # an API error. Require two consecutive complete scans to confirm
            # that an EBS volume disappeared before dropping its finding.
            is_ebs_finding = (finding.get("code") == "EBS_VOLUME_UNENCRYPTED"
                              or str(finding_id).startswith("EBS-UNENCRYPTED-"))
            volume_id = finding.get("resource_id")
            if complete:
                if not is_ebs_finding or not volume_id:
                    continue
                volumes = current.get("inventory", {}).get("ebs_volumes", [])
                if any(volume.get("VolumeId") == volume_id for volume in volumes):
                    continue
                missing_scans = int(finding.get("missing_complete_scans", 0)) + 1
                if missing_scans >= 2:
                    continue
                current_findings.append({**finding, "missing_complete_scans": missing_scans,
                    "retained_from_previous_scan": True,
                    "retention_note":"The volume was missing from one complete scan. CloudBlast will clear this finding only after a second consecutive complete scan confirms it is absent."})
                present_ids.add(finding_id)
                retained_count += 1
            else:
                current_findings.append({**finding,"retained_from_previous_scan":True,
                    "retention_note":"Still listed because this scan was incomplete. A complete scan must confirm it is resolved."})
                present_ids.add(finding_id)
                retained_count += 1
    report["retained_finding_count"] = retained_count
    return report


def _read_only_scan_loop(regions, profile, include_iam, report_path, interval_seconds, metric_thresholds,
                         include_s3_request_metrics=False, include_research_extensions=False,
                         include_iam_inventory=False, include_audit_evidence=False):
    while True:
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with SCAN_STATE_LOCK:
            SCAN_STATE.update({"status": "scanning", "last_started_at": started,
                "message": "Collecting an updated AWS report."})
        try:
            with AWS_OPERATION_LOCK:
                report = build_live_report(regions, profile, include_iam, metric_thresholds,
                                           include_s3_request_metrics, include_research_extensions,
                                           include_iam_inventory, include_audit_evidence)
            report = _retain_findings_when_collection_is_partial(report, report_path)
            write_report(report, report_path)
            if Handler.report_archive_dir:
                _archive_report(report, Handler.report_archive_dir)
            completed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            collection_status = report.get("collection_status", "unknown")
            with SCAN_STATE_LOCK:
                SCAN_STATE.update({"status": collection_status, "last_completed_at": completed,
                    "last_collection_status": collection_status,
                    "message": "Latest scan completed." if collection_status == "complete"
                                else "Latest scan is partial; review collection errors and permissions."})
        except Exception as exc:
            completed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            with SCAN_STATE_LOCK:
                SCAN_STATE.update({"status": "error", "last_completed_at": completed,
                    "last_collection_status": "unavailable",
                    "message": f"Read-only scan failed ({type(exc).__name__}); the previous report is retained."})
        time.sleep(interval_seconds)


class Handler(SimpleHTTPRequestHandler):
    report_path = None
    scan_config = None
    report_archive_dir = None

    def _start_scan(self):
        if self.scan_config is None:
            return False
        with SCAN_STATE_LOCK:
            if SCAN_STATE.get("status") == "scanning":
                return False
            SCAN_STATE.update({"status": "scanning", "message": "Collecting an updated AWS report."})
        threading.Thread(target=_run_one_read_only_scan, kwargs=self.scan_config, daemon=True).start()
        return True

    def do_GET(self):
        if self.path == "/api/reports":
            reports = []
            if self.report_archive_dir and self.report_archive_dir.exists():
                for path in sorted(self.report_archive_dir.glob("*.json"), reverse=True)[:500]:
                    try:
                        report = json.loads(path.read_text(encoding="utf-8"))
                        reports.append({"id": path.stem, "generated_at": report.get("generated_at"),
                            "collection_status": report.get("collection_status", "unknown"),
                            "regions": len(report.get("regions", [])),
                            "findings": sum(len((region.get("detection") or {}).get("findings", [])) for region in report.get("regions", [])),
                            "download_url": f"/api/reports/{path.stem}.pdf"})
                    except (OSError, json.JSONDecodeError):
                        continue
            self._json_response(200, {"reports": reports})
            return
        if self.path.startswith("/api/reports/") and self.path.endswith(".pdf"):
            report_id = self.path[len("/api/reports/"):-4]
            if not re.fullmatch(r"[0-9A-Za-zTZ_-]+", report_id):
                self.send_error(404); return
            try:
                report = json.loads((self.report_archive_dir / f"{report_id}.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self.send_error(404); return
            body = build_scan_pdf(report)
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", f'attachment; filename="cloudblast-{report_id}.pdf"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
            return
        if self.path == "/api/live":
            try: body = self.report_path.read_bytes(); self.send_response(200)
            except FileNotFoundError: body = b'{"status":"waiting_for_report","message":"No scan report exists. Run run_live_pipeline.py to scan the configured AWS account."}'; self.send_response(404)
            except OSError: body = b'{"status":"report_unavailable","message":"The report file could not be read."}'; self.send_response(503)
            self.send_header("Content-Type", "application/json"); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body); return
        if self.path == "/api/status":
            with SCAN_STATE_LOCK:
                body = json.dumps(SCAN_STATE).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        return super().do_GET()

    def do_POST(self):
        if self.path != "/api/scan":
            self.send_error(404)
            return
        if self.scan_config is None:
            self.send_response(409)
            body = b'{"status":"saved_report_only","message":"Live scanning is disabled."}'
        elif self._start_scan():
            self.send_response(202)
            body = b'{"status":"scanning","message":"AWS scan started."}'
        else:
            self.send_response(409)
            body = b'{"status":"scanning","message":"A scan is already running."}'
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json_response(self, status, value):
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def _run_one_read_only_scan(regions, profile, include_iam, report_path, metric_thresholds,
                            include_s3_request_metrics=False, include_research_extensions=False,
                            include_iam_inventory=False, include_audit_evidence=False):
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with SCAN_STATE_LOCK:
        SCAN_STATE.update({"status": "scanning", "last_started_at": started,
            "message": "Collecting an updated AWS report."})
    try:
        with AWS_OPERATION_LOCK:
            report = build_live_report(regions, profile, include_iam, metric_thresholds,
                                       include_s3_request_metrics, include_research_extensions,
                                       include_iam_inventory, include_audit_evidence)
        report = _retain_findings_when_collection_is_partial(report, report_path)
        write_report(report, report_path)
        if Handler.report_archive_dir:
            _archive_report(report, Handler.report_archive_dir)
        completed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        collection_status = report.get("collection_status", "unknown")
        with SCAN_STATE_LOCK:
            SCAN_STATE.update({"status": collection_status, "last_completed_at": completed,
                "last_collection_status": collection_status,
                "message": "Latest scan completed." if collection_status == "complete"
                                else "Scan partial · review collection errors"})
    except Exception as exc:
        completed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with SCAN_STATE_LOCK:
            SCAN_STATE.update({"status": "error", "last_completed_at": completed,
                "last_collection_status": "unavailable",
                "message": f"Scan failed · {type(exc).__name__}; showing last successful report"})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",default="monitoring/reports/latest_live_bundle.json")
    p.add_argument("--dashboard",default="../dashboard/dist", help="Built Vite directory (run npm run build first)")
    p.add_argument("--port",type=int,default=8000)
    p.add_argument("--regions", nargs="+", default=["eu-north-1"], help="Regions to scan in live-monitor mode")
    p.add_argument("--profile")
    p.add_argument("--scan-interval-seconds",type=int,default=30,
        help="Read-only scan frequency in seconds (minimum 30); use 0 for saved-report-only mode")
    p.add_argument("--include-iam-instance-profiles",action="store_true",
        help="Opt in to iam:GetInstanceProfile reads when profiles are discovered")
    p.add_argument("--include-s3-request-metrics",action="store_true",
        help="Read existing S3 request-metrics configurations (s3:GetMetricsConfiguration); does not create configurations")
    scope = p.add_mutually_exclusive_group()
    scope.add_argument("--include-research-extensions",dest="include_research_extensions",action="store_true",
        help="Include supported EBS, Lambda, ELBv2, and S3 notification discovery (enabled by default)")
    scope.add_argument("--basic-scope-only",dest="include_research_extensions",action="store_false",
        help="Skip EBS, Lambda, ELBv2, and S3 notification discovery")
    p.set_defaults(include_research_extensions=True)
    p.add_argument("--include-iam-inventory",action="store_true",
        help="Read IAM users/groups/roles and policy attachments; does not evaluate permissions")
    p.add_argument("--include-audit-evidence",action="store_true",
        help="Read existing AWS Config history and recent CloudTrail management events; does not enable services")
    p.add_argument("--s3-object-count-threshold", type=_non_negative_threshold,
        help="Optional operator-defined daily S3 object-count alert threshold")
    p.add_argument("--s3-size-threshold-bytes", type=_non_negative_threshold,
        help="Optional operator-defined daily StandardStorage size alert threshold")
    p.add_argument("--lambda-errors-threshold", type=_non_negative_threshold,
        help="Optional operator-defined Lambda Errors metric threshold per collection period")
    p.add_argument("--lambda-throttles-threshold", type=_non_negative_threshold,
        help="Optional operator-defined Lambda Throttles metric threshold per collection period")
    a=p.parse_args()
    if a.scan_interval_seconds not in (0,) and a.scan_interval_seconds < 30:
        p.error("--scan-interval-seconds must be 0 or at least 30 to limit AWS API polling.")
    # Resolve first: changing directory to serve the dashboard must not change
    # where the API looks for the generated report.
    Handler.report_path=Path(a.report).resolve()
    Handler.report_archive_dir = Handler.report_path.parent / "archive"
    server = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    s3_thresholds = {}
    if a.s3_object_count_threshold is not None:
        s3_thresholds["NumberOfObjects"] = a.s3_object_count_threshold
    if a.s3_size_threshold_bytes is not None:
        s3_thresholds["BucketSizeBytes"] = a.s3_size_threshold_bytes
    metric_thresholds = {"S3Bucket": s3_thresholds} if s3_thresholds else None
    lambda_thresholds = {}
    if a.lambda_errors_threshold is not None:
        lambda_thresholds["Errors"] = a.lambda_errors_threshold
    if a.lambda_throttles_threshold is not None:
        lambda_thresholds["Throttles"] = a.lambda_throttles_threshold
    if lambda_thresholds:
        metric_thresholds = metric_thresholds or {}
        metric_thresholds["LambdaFunction"] = lambda_thresholds
    if a.scan_interval_seconds:
        SCAN_STATE.update({"mode":"periodic_read_only_scan", "status":"starting",
            "scan_interval_seconds":a.scan_interval_seconds,
            "message":"Connecting to AWS…"})
        scan_options = {
            "regions":a.regions,
            "profile":a.profile,
            "include_iam":a.include_iam_instance_profiles,
            "report_path":Handler.report_path,
            "metric_thresholds":metric_thresholds,
            "include_s3_request_metrics":a.include_s3_request_metrics,
            "include_research_extensions":a.include_research_extensions,
            "include_iam_inventory":a.include_iam_inventory,
            "include_audit_evidence":a.include_audit_evidence,
        }
        Handler.scan_config = dict(scan_options)
        threading.Thread(target=_read_only_scan_loop,
            kwargs={**scan_options, "interval_seconds":a.scan_interval_seconds}, daemon=True).start()
    else:
        SCAN_STATE.update({"mode":"saved_report_only", "status":"idle", "scan_interval_seconds":0,
            "message":"Saved-report mode; no AWS scan runs automatically."})
    import os
    os.chdir(Path(a.dashboard).resolve())
    mode=f"read-only scan every {a.scan_interval_seconds}s" if a.scan_interval_seconds else "saved report only"
    print(f"Dashboard: http://127.0.0.1:{a.port} ({mode}; action-needed findings are manual; UI refreshes every 5 seconds)")
    with server:
        server.serve_forever()

if __name__ == "__main__":
    main()
