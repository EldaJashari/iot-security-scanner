import sys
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
        scan = Mock(return_value={"scan_id": "scan-1", "report_path": "reports/scan.json"})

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
