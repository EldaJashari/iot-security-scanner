import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import scan_history


def _http_evidence(reachable=True):
    return {
        "http": [{
            "target_name": "IoT Camera",
            "reachable": reachable,
            "endpoints": [{"path": "/config", "reachable": reachable, "status_code": 200 if reachable else None}],
        }],
    }


def _network_evidence(open_ports=None):
    return {"network": {"open_ports": open_ports or [], "summary": {"total_open_ports": len(open_ports or [])}}}


def _complete_sensor_evidence():
    return {"mqtt": {
        "reachable": True,
        "checks": {"subscribe": [{
            "topic": "iot/sensor/data", "allowed": True,
            "messages_received": 0, "sample_message": None,
        }]},
    }}


def _finding(finding_id, target="IoT Camera", endpoint="/config"):
    return {
        "finding_id": finding_id,
        "type": "unauthenticated_sensitive_endpoint",
        "target": target,
        "endpoint": endpoint,
        "severity": "High",
    }


def _device(name, port, status="Reachable", device_type="IoT Camera", service="http", ip="127.0.0.1"):
    return {
        "device_name": name,
        "device_type": device_type,
        "device_id": None,
        "ip_address": ip,
        "port": port,
        "protocol": "tcp",
        "service": service,
        "status": status,
    }


def _report(scan_id, findings=None, devices=None, evidence=None, timestamp=None):
    return {
        "scan_id": scan_id,
        "report_generated_at": timestamp or f"2026-12-18T10:00:{scan_id[-1]}+00:00",
        "findings": findings or [],
        "inventory": {"devices": devices or []},
        "evidence": evidence or {},
    }


class TestScanHistory(unittest.TestCase):
    def test_previous_report_ordering_handles_legacy_and_offset_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            history_dir = Path(tmp)
            older = _report("scan-1", timestamp="2026-01-01T02:00:00+02:00")
            latest = _report("scan-2", timestamp="2026-01-01T01:00:00")
            for report in (older, latest):
                (history_dir / f"{report['scan_id']}.json").write_text(
                    json.dumps(report), encoding="utf-8"
                )
            previous = scan_history._previous_report(history_dir, "scan-3")
            self.assertEqual(previous["scan_id"], "scan-2")

    def test_new_resolved_and_persistent_findings(self):
        previous = _report(
            "scan-1",
            findings=[_finding("persistent"), _finding("resolved")],
        )
        current = _report(
            "scan-2",
            findings=[_finding("persistent"), _finding("new")],
            evidence=_http_evidence(),
        )
        changes = scan_history.compare_reports(current, previous)
        self.assertEqual([item["finding_id"] for item in changes["findings"]["new"]], ["new"])
        self.assertEqual([item["finding_id"] for item in changes["findings"]["resolved"]], ["resolved"])
        self.assertEqual([item["finding_id"] for item in changes["findings"]["persistent"]], ["persistent"])
        self.assertEqual(changes["findings"]["unknown"], [])

    def test_newly_detected_and_missing_devices(self):
        old_camera = _device("IoT Camera", 8080)
        old_sensor = _device("Smart Sensor", None, device_type="IoT Sensor")
        old_sensor["associated_device"] = "MQTT Broker (127.0.0.1:1883)"
        old_sensor["protocol"] = "MQTT"
        previous = _report("scan-1", devices=[old_camera, old_sensor])
        gateway = _device("IoT Gateway", 8081, device_type="IoT Gateway")
        sensor_not_detected = dict(old_sensor, device_name="Smart Sensor (not detected)", status="Not detected")
        current = _report(
            "scan-2",
            devices=[gateway, sensor_not_detected],
            evidence={**_network_evidence(), **_complete_sensor_evidence()},
        )
        changes = scan_history.compare_reports(current, previous)["inventory"]
        self.assertEqual([device["device_name"] for device in changes["newly_detected"]], ["IoT Gateway"])
        missing_names = [item["device"]["device_name"] for item in changes["no_longer_detected"]]
        self.assertIn("IoT Camera", missing_names)
        self.assertIn("Smart Sensor (not detected)", missing_names)

    def test_port_and_service_changes_are_reported(self):
        previous = _report("scan-1", devices=[_device("IoT Camera", 8080)])
        current = _report(
            "scan-2", devices=[_device("IoT Camera", 8082, service="http-alt")],
            evidence=_network_evidence(),
        )
        changed = scan_history.compare_reports(current, previous)["inventory"]["changed"]
        self.assertEqual(len(changed), 1)
        self.assertEqual(changed[0]["changes"]["port"], {"previous": 8080, "current": 8082})
        self.assertEqual(changed[0]["changes"]["service"], {"previous": "http", "current": "http-alt"})

    def test_incomplete_scanners_leave_findings_and_devices_unknown(self):
        camera = _device("IoT Camera", 8080)
        sensor = _device("Smart Sensor", None, device_type="IoT Sensor")
        sensor["associated_device"] = "MQTT Broker (127.0.0.1:1883)"
        previous = _report("scan-1", findings=[_finding("old")], devices=[camera, sensor])
        current = _report(
            "scan-2", evidence={**_http_evidence(reachable=False), "mqtt": {"reachable": False}},
        )
        changes = scan_history.compare_reports(current, previous)
        self.assertEqual(changes["findings"]["resolved"], [])
        self.assertEqual([item["finding_id"] for item in changes["findings"]["unknown"]], ["old"])
        self.assertEqual(len(changes["inventory"]["unknown"]), 2)
        self.assertEqual(changes["inventory"]["no_longer_detected"], [])

    def test_first_scan_uses_empty_baseline_without_error(self):
        changes = scan_history.compare_reports(_report(
            "scan-1", findings=[_finding("first-finding")],
            devices=[_device("IoT Camera", 8080)],
        ))
        self.assertTrue(changes["first_scan"])
        self.assertIsNone(changes["compared_to_scan_id"])
        self.assertEqual([item["finding_id"] for item in changes["findings"]["new"]], ["first-finding"])
        self.assertEqual([item["device_name"] for item in changes["inventory"]["newly_detected"]], ["IoT Camera"])

    def test_duplicate_scan_id_does_not_create_another_history_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            history_dir = Path(tmp)
            first = _report("scan-1", findings=[_finding("f1")], evidence=_http_evidence())
            scan_history.record_scan(first, history_dir)
            duplicate = _report("scan-1", findings=[_finding("different")])
            scan_history.record_scan(duplicate, history_dir)
            files = list(history_dir.glob("*.json"))
            self.assertEqual(len(files), 1)
            stored = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(stored["scan_id"], "scan-1")
            self.assertEqual(duplicate["change_detection"], first["change_detection"])

    def test_recorded_history_uses_previous_valid_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            history_dir = Path(tmp)
            scan_history.record_scan(_report("scan-1", findings=[_finding("f1")]), history_dir)
            (history_dir / "invalid.json").write_text("not json", encoding="utf-8")
            current = _report("scan-2", findings=[_finding("f1")])
            scan_history.record_scan(current, history_dir)
            self.assertEqual(current["change_detection"]["compared_to_scan_id"], "scan-1")
            self.assertEqual([f["finding_id"] for f in current["change_detection"]["findings"]["persistent"]], ["f1"])


if __name__ == "__main__":
    unittest.main()
