"""Offline regression checks for the dashboard's saved-report API."""

from io import BytesIO
import json
from unittest.mock import Mock

import pytest

from dashboard_server import Handler


@pytest.fixture
def handler(tmp_path):
    request = Handler.__new__(Handler)
    request.report_path = tmp_path / "live.json"
    request.report_archive_dir = tmp_path / "archive"
    request.report_archive_dir.mkdir()
    request.send_response = Mock()
    request.send_header = Mock()
    request.end_headers = Mock()
    request.send_error = Mock()
    request.wfile = BytesIO()
    return request


@pytest.mark.parametrize("has_report", [False, True], ids=["waiting", "available"])
def test_live_report_response(handler, has_report):
    report = {"collection_status": "complete", "regions": []}
    if has_report:
        handler.report_path.write_text(json.dumps(report), encoding="utf-8")
    handler.path = "/api/live"

    handler.do_GET()

    handler.send_response.assert_called_once_with(200 if has_report else 404)
    handler.send_header.assert_any_call("Cache-Control", "no-store")
    body = json.loads(handler.wfile.getvalue())
    if has_report:
        assert body == report
    else:
        assert body["status"] == "waiting_for_report"


def test_archive_lists_valid_snapshot_after_unreadable_json(handler):
    (handler.report_archive_dir / "2026-12-02T20-00-00.json").write_text("{", encoding="utf-8")
    report = {"generated_at": "2026-12-02T19:00:00+00:00", "collection_status": "incomplete",
              "regions": [{"detection": {"findings": [{"code": "INSTANCE_STOPPED"}]}}]}
    report_id = "2026-12-02T19-00-00"
    (handler.report_archive_dir / f"{report_id}.json").write_text(json.dumps(report), encoding="utf-8")
    handler.path = "/api/reports"

    handler.do_GET()

    handler.send_response.assert_called_once_with(200)
    assert json.loads(handler.wfile.getvalue()) == {"reports": [{
        "id": report_id, "generated_at": report["generated_at"], "collection_status": "incomplete",
        "regions": 1, "findings": 1, "download_url": f"/api/reports/{report_id}.pdf",
    }]}


def test_archived_report_exports_pdf(handler):
    report_id = "2026-12-02T19-00-00"
    (handler.report_archive_dir / f"{report_id}.json").write_text(
        json.dumps({"generated_at": "2026-12-02T19:00:00+00:00", "regions": []}),
        encoding="utf-8",
    )
    handler.path = f"/api/reports/{report_id}.pdf"

    handler.do_GET()

    handler.send_response.assert_called_once_with(200)
    handler.send_header.assert_any_call("Content-Type", "application/pdf")
    assert handler.wfile.getvalue().startswith(b"%PDF-")


def test_missing_archive_returns_404(handler):
    handler.path = "/api/reports/missing.pdf"

    handler.do_GET()

    handler.send_error.assert_called_once_with(404)


def test_saved_report_mode_rejects_scan(handler):
    handler.path = "/api/scan"
    handler.scan_config = None
    handler._start_scan = Mock()

    handler.do_POST()

    handler.send_response.assert_called_once_with(409)
    assert json.loads(handler.wfile.getvalue())["status"] == "saved_report_only"
    handler._start_scan.assert_not_called()
