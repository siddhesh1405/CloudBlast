"""Offline checks for periodic dashboard scanning and report retention."""
import json

import pytest

import dashboard_server


def _run_one_scan(monkeypatch, *args):
    class StopAfterOneScan(Exception):
        pass

    monkeypatch.setattr(dashboard_server.time, "sleep", lambda _interval: (_ for _ in ()).throw(StopAfterOneScan()))
    with pytest.raises(StopAfterOneScan):
        dashboard_server._read_only_scan_loop(*args)


def test_periodic_scan_writes_latest_complete_report(tmp_path, monkeypatch):
    report_path = tmp_path / "latest.json"
    report = {"collection_status": "complete", "regions": []}
    monkeypatch.setattr(dashboard_server, "build_live_report", lambda *_args: report)
    _run_one_scan(monkeypatch, ["eu-north-1"], None, False, report_path, 60, None)

    assert json.loads(report_path.read_text()) == report
    assert dashboard_server.SCAN_STATE["status"] == "complete"
    assert dashboard_server.SCAN_STATE["last_collection_status"] == "complete"


def test_periodic_scan_failure_retains_previous_report_and_sets_error(tmp_path, monkeypatch):
    report_path = tmp_path / "latest.json"
    previous_report = {"collection_status": "complete", "marker": "last-good"}
    report_path.write_text(json.dumps(previous_report))

    def fail_scan(*_args):
        raise RuntimeError("credential details must not reach status")

    monkeypatch.setattr(dashboard_server, "build_live_report", fail_scan)
    _run_one_scan(monkeypatch, ["eu-north-1"], None, False, report_path, 60, None)

    assert json.loads(report_path.read_text()) == previous_report
    assert dashboard_server.SCAN_STATE["status"] == "error"
    assert dashboard_server.SCAN_STATE["last_collection_status"] == "unavailable"
    assert "previous report is retained" in dashboard_server.SCAN_STATE["message"]
    assert "credential details" not in dashboard_server.SCAN_STATE["message"]
