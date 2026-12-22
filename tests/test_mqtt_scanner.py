import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import mqtt_scanner


def _vulnerable_checks():
    return {
        "anonymous_connection": {"allowed": True, "reason_code": "Success"},
        "subscribe": [
            {
                "topic": "iot/sensor/data",
                "allowed": True,
                "granted_qos": 0,
                "messages_received": 2,
                "sample_message": {"topic": "iot/sensor/data", "payload": '{"device_id": "smart-sensor-01"}'},
            },
            {"topic": "iot/security-test", "allowed": True, "granted_qos": 0, "messages_received": 0},
        ],
        "publish": [
            {"topic": "iot/security-test", "allowed": True, "delivery_confirmed": True, "marker": "m1"},
        ],
        "wildcard_subscribe": {"allowed": True, "messages_received": 3},
        "sys_topic": {
            "allowed": True,
            "sample_message": {"topic": "$SYS/broker/version", "payload": "mosquitto version 2.0.18"},
        },
        "tls_port": {"port": 8883, "open": False},
    }


class TestMqttScanner(unittest.TestCase):
    def test_default_scanner_publish_targets_never_include_device_commands(self):
        self.assertEqual(mqtt_scanner.DEFAULT_PUBLISH_TOPICS, ["iot/security-test"])
        self.assertFalse(any(topic.endswith("/command") for topic in mqtt_scanner.DEFAULT_PUBLISH_TOPICS))

    def test_build_findings_flags_all_insecure_settings(self):
        findings = mqtt_scanner.build_findings("127.0.0.1", 1883, _vulnerable_checks())
        types = [f["type"] for f in findings]
        self.assertIn("mqtt_anonymous_connection", types)
        self.assertEqual(types.count("mqtt_anonymous_subscribe"), 2)
        self.assertIn("mqtt_anonymous_publish", types)
        self.assertIn("mqtt_wildcard_subscribe", types)
        self.assertIn("mqtt_sys_info_disclosure", types)
        self.assertIn("mqtt_no_tls", types)

    def test_subscribe_with_received_data_is_marked_as_data_exposed(self):
        findings = mqtt_scanner.build_findings("127.0.0.1", 1883, _vulnerable_checks())
        sensor = [f for f in findings if f.get("topic") == "iot/sensor/data"][0]
        self.assertTrue(sensor["data_exposed"])
        self.assertEqual(sensor["evidence"]["messages_received"], 2)

    def test_unconfirmed_publish_is_not_marked_confirmed(self):
        checks = _vulnerable_checks()
        checks["publish"][0]["delivery_confirmed"] = False
        findings = mqtt_scanner.build_findings("127.0.0.1", 1883, checks)
        pub = [f for f in findings if f["type"] == "mqtt_anonymous_publish"][0]
        self.assertFalse(pub["confirmed"])

    def test_hardened_broker_only_reports_missing_tls(self):
        checks = {
            "anonymous_connection": {"allowed": False, "reason_code": "Not authorized"},
            "tls_port": {"port": 8883, "open": False},
        }
        findings = mqtt_scanner.build_findings("127.0.0.1", 1883, checks)
        self.assertEqual([f["type"] for f in findings], ["mqtt_no_tls"])

    def test_scan_handles_unreachable_broker_gracefully(self):
        result = mqtt_scanner.scan_mqtt_broker(host="127.0.0.1", port=59998, listen_seconds=0)
        self.assertFalse(result["reachable"])
        self.assertEqual(result["findings"], [])


@unittest.skipUnless(mqtt_scanner.check_tcp_port("127.0.0.1", 1883, timeout=0.5),
                     "Lab broker not running on 127.0.0.1:1883 (run: docker compose up -d)")
class TestMqttScannerLive(unittest.TestCase):
    """Runs only when the Docker lab broker is up."""

    def test_lab_broker_allows_anonymous_access(self):
        result = mqtt_scanner.scan_mqtt_broker(listen_seconds=1)
        self.assertTrue(result["reachable"])
        self.assertTrue(result["checks"]["anonymous_connection"]["allowed"])
        types = [f["type"] for f in result["findings"]]
        self.assertIn("mqtt_anonymous_publish", types)


if __name__ == "__main__":
    unittest.main()
