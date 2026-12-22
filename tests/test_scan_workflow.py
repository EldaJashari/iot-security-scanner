import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import main
from dashboard import app as dashboard_app
from scanner import network_scanner


class FakeStatus:
    def __init__(self):
        self.updates = []

    def update(self, **values):
        self.updates.append(values)


class TestScanWorkflow(unittest.TestCase):
    def test_dashboard_button_handler_calls_scanner_and_reports_completion(self):
        status = FakeStatus()
        session = {}
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = Path(tmp) / "reports"
            reports_root.mkdir()
            report_path = reports_root / "scan.json"
            report_path.write_text(json.dumps({"scan_id": "scan-1", "findings": [], "inventory": {}}), encoding="utf-8")
            scan = Mock(return_value={"scan_id": "scan-1", "report_path": str(report_path)})
            with patch.object(dashboard_app, "REPORTS_DIR", reports_root):
                dashboard_app._run_scan(status, session_state=session, scan_callable=scan)

        scan.assert_called_once()
        self.assertEqual(session["scan_run_result"]["ok"], True)
        self.assertFalse(session["scan_in_progress"])
        self.assertEqual(status.updates[-1]["state"], "complete")

    def test_dashboard_handler_rejects_duplicate_scan_in_session(self):
        status = FakeStatus()
        session = {"scan_in_progress": True}
        scan = Mock()

        dashboard_app._run_scan(status, session_state=session, scan_callable=scan)

        scan.assert_not_called()
        self.assertEqual(status.updates, [])

    @patch.object(dashboard_app, "run_scan")
    @patch.object(dashboard_app.docker_launcher, "run_container_scan")
    def test_dashboard_iot_lab_mode_uses_host_launcher(self, launcher, ordinary):
        status = FakeStatus()
        session = {}
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = Path(tmp) / "reports"
            reports_root.mkdir()
            report_path = reports_root / "lab.json"
            report_path.write_text(json.dumps({"scan_id": "lab-1", "findings": [], "inventory": {"devices": []}}), encoding="utf-8")
            launcher.return_value = {"scan_id": "lab-1", "report_path": str(report_path), "container_report_path": "/app/reports/lab.json"}
            with patch.object(dashboard_app, "REPORTS_DIR", reports_root):
                dashboard_app._run_scan(status, session, scan_callable=None, scan_mode="IoT Lab (Docker)")
        launcher.assert_called_once()
        ordinary.assert_not_called()
        self.assertTrue(session["scan_run_result"]["ok"])
        self.assertEqual(session["scan_run_result"]["scan_id"], "lab-1")
        self.assertEqual(session["scan_run_result"]["report_path"], str(report_path))

    @patch.object(dashboard_app.docker_launcher, "run_container_scan")
    @patch.object(dashboard_app, "run_scan")
    def test_dashboard_ordinary_mode_uses_local_scan_without_docker(self, ordinary, launcher):
        status = FakeStatus()
        session = {}
        with tempfile.TemporaryDirectory() as tmp:
            reports_root = Path(tmp) / "reports"
            reports_root.mkdir()
            report_path = reports_root / "local.json"
            report_path.write_text(json.dumps({"scan_id": "local-1", "findings": [], "inventory": {}}), encoding="utf-8")
            ordinary.return_value = {"scan_id": "local-1", "report_path": str(report_path)}
            with patch.object(dashboard_app, "REPORTS_DIR", reports_root):
                dashboard_app._run_scan(status, session, scan_mode="Ordinary network")
        ordinary.assert_called_once()
        launcher.assert_not_called()
        self.assertTrue(session["scan_run_result"]["ok"])

    def test_dashboard_report_failure_clears_previous_success_and_resets_progress(self):
        status = FakeStatus()
        session = {"scan_run_result": {"ok": True, "scan_id": "old"}}
        scan = Mock(return_value={"scan_id": "new", "report_path": "missing.json"})
        dashboard_app._run_scan(status, session, scan_callable=scan)
        self.assertFalse(session["scan_run_result"]["ok"])
        self.assertNotIn("scan_id", session["scan_run_result"])
        self.assertFalse(session["scan_in_progress"])
        self.assertEqual(status.updates[-1]["state"], "error")

    def test_dashboard_rejects_report_path_outside_reports_directory(self):
        status = FakeStatus()
        session = {}
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside.json"
            outside.write_text(json.dumps({"scan_id": "escape", "findings": [], "inventory": {}}), encoding="utf-8")
            scan = Mock(return_value={"scan_id": "escape", "report_path": str(outside)})
            with patch.object(dashboard_app, "REPORTS_DIR", Path(tmp) / "reports"):
                dashboard_app._run_scan(status, session, scan_callable=scan)
        self.assertFalse(session["scan_run_result"]["ok"])
        self.assertIn("outside the reports directory", session["scan_run_result"]["stderr"])
        self.assertFalse(session["scan_in_progress"])

    def test_dashboard_shows_clear_missing_nmap_failure(self):
        status = FakeStatus()
        session = {}
        scan = Mock(side_effect=RuntimeError("Nmap is not installed or not in PATH."))

        dashboard_app._run_scan(status, session_state=session, scan_callable=scan)

        self.assertFalse(session["scan_run_result"]["ok"])
        self.assertIn("Nmap is unavailable", session["scan_run_result"]["stderr"])
        self.assertIn("No report or scan history was saved", session["scan_run_result"]["stderr"])
        self.assertEqual(status.updates[-1]["state"], "error")

    def test_missing_nmap_stops_before_report_or_history_writes(self):
        with (
            patch.object(network_scanner, "scan_network", side_effect=RuntimeError("Nmap is not installed or not in PATH.")),
            patch.object(main.report_generator, "generate_report") as generate_report,
            patch.object(main.report_generator, "save_report") as save_report,
            patch.object(main.scan_history, "record_scan") as record_scan,
        ):
            with self.assertRaisesRegex(RuntimeError, "Nmap is not installed"):
                main.run_scan()

        generate_report.assert_not_called()
        save_report.assert_not_called()
        record_scan.assert_not_called()

    def test_process_wide_lock_rejects_concurrent_scan(self):
        self.assertTrue(main._SCAN_LOCK.acquire(blocking=False))
        try:
            with self.assertRaises(main.ScanAlreadyRunningError):
                main.run_scan()
        finally:
            main._SCAN_LOCK.release()


if __name__ == "__main__":
    unittest.main()
