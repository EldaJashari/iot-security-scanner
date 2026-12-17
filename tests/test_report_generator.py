import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import report_generator, risk_analyzer


class TestReportGenerator(unittest.TestCase):
    def setUp(self):
        self.findings = risk_analyzer.analyze_findings([
            {
                "type": "mqtt_anonymous_publish",
                "topic": "iot/security-test",
                "detail": "Anonymous client published a test message.",
                "confirmed": True,
            },
            {"type": "mqtt_sys_info_disclosure", "detail": "Version readable."},
        ])

    def test_each_entry_has_required_fields(self):
        report = report_generator.generate_report("MQTT Broker (127.0.0.1:1883)", self.findings)
        self.assertEqual(len(report["findings"]), 2)
        for entry in report["findings"]:
            for key in ("timestamp", "device", "finding", "severity", "recommendation"):
                self.assertIn(key, entry)
                self.assertTrue(entry[key])
        self.assertEqual(report["summary"]["total"], 2)

    def test_unclassified_findings_are_classified_automatically(self):
        report = report_generator.generate_report("Device", [{"type": "mqtt_anonymous_connection"}])
        self.assertEqual(report["findings"][0]["severity"], "Medium")

    def test_save_and_load_round_trip(self):
        report = report_generator.generate_report("MQTT Broker", self.findings)
        with tempfile.TemporaryDirectory() as tmp:
            path = report_generator.save_report(report, output_dir=tmp)
            self.assertTrue(path.exists())
            self.assertEqual(path.suffix, ".json")
            loaded = report_generator.load_report(path)
        self.assertEqual(loaded, report)


if __name__ == "__main__":
    unittest.main()
