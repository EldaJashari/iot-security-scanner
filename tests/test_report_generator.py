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

    def test_report_includes_schema_scan_id_inventory_and_scanner_evidence(self):
        inventory = {"total_devices": 1, "devices": [{"device_id": "iot-camera-01"}]}
        evidence = {
            "network": {"open_ports": [{"port": 8080}]},
            "http": [{"target_name": "IoT Camera"}],
            "mqtt": {"reachable": True},
        }
        report = report_generator.generate_report(
            "IoT Lab", self.findings, inventory=inventory, evidence=evidence
        )
        self.assertEqual(report["schema_version"], "1.0")
        self.assertTrue(report["scan_id"])
        self.assertEqual(report["inventory"], inventory)
        self.assertEqual(report["evidence"], evidence)
        self.assertEqual(report["summary"]["total"], 2)

    def test_finding_ids_are_stable_for_the_same_finding(self):
        finding = {
            "type": "unauthenticated_sensitive_endpoint",
            "target": "IoT Camera",
            "endpoint": "/config",
        }
        first = report_generator.generate_report("IoT Lab", [finding])
        second = report_generator.generate_report("IoT Lab", [finding])
        self.assertEqual(first["findings"][0]["finding_id"], second["findings"][0]["finding_id"])
        self.assertNotEqual(first["scan_id"], second["scan_id"])

    def test_distinct_assets_or_endpoints_get_distinct_finding_ids(self):
        findings = [
            {"type": "missing_security_headers", "target": "IoT Camera", "endpoint": "/status"},
            {"type": "missing_security_headers", "target": "IoT Camera", "endpoint": "/config"},
            {"type": "missing_security_headers", "target": "IoT Gateway", "endpoint": "/status"},
        ]
        report = report_generator.generate_report("IoT Lab", findings)
        ids = [finding["finding_id"] for finding in report["findings"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_missing_optional_inventory_and_evidence_are_safe(self):
        report = report_generator.generate_report("Device", [])
        self.assertEqual(report["inventory"], {})
        self.assertEqual(report["evidence"], {})
        self.assertEqual(report["summary"]["total"], 0)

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
