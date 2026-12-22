import json
import sys
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.thermostat import smart_thermostat as thermostat
from scanner import device_fingerprinting


class ThermostatTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.publish.return_value.rc = 0
        self.device = thermostat.Thermostat(self.client, interval=2)

    def test_topic_schema_readings_and_timestamp(self):
        self.device.connected.set()
        self.assertTrue(self.device.publish_once())
        topic, raw = self.client.publish.call_args.args
        message = json.loads(raw)
        self.assertEqual(topic, "iot/thermostat/smart-thermostat-01/data")
        self.assertEqual(message["device_id"], "smart-thermostat-01")
        self.assertEqual(message["device_type"], "smart_thermostat")
        self.assertTrue(20 <= message["temperature_c"] <= 24)
        self.assertTrue(35 <= message["humidity_percent"] <= 55)
        datetime.fromisoformat(message["timestamp"])

    def test_readings_vary_smoothly_and_interval_is_configurable(self):
        self.assertEqual(self.device.interval, 2)
        previous = self.device.reading()
        current = self.device.reading()
        tolerance = 1e-9
        self.assertLessEqual(
            abs(current["temperature_c"] - previous["temperature_c"]),
            0.3 + tolerance,
        )
        self.assertLessEqual(
            abs(current["humidity_percent"] - previous["humidity_percent"]),
            0.8 + tolerance,
        )

    def test_disconnected_and_failed_publish_are_handled(self):
        self.assertFalse(self.device.publish_once())
        self.client.publish.assert_not_called()
        self.device.connected.set()
        self.client.publish.return_value.rc = 4
        self.assertFalse(self.device.publish_once())

    def test_connection_callbacks_update_state(self):
        self.device._on_connect(None, None, None, 0, None)
        self.assertTrue(self.device.connected.is_set())
        self.device._on_disconnect(None, None, None, 1, None)
        self.assertFalse(self.device.connected.is_set())

    def test_compose_service_uses_internal_network_identity_and_no_ports(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        section = compose.split("  smart-thermostat:", 1)[1].split("\n  scanner:", 1)[0]
        self.assertIn("mosquitto", section)
        self.assertIn('MQTT_PORT: "1883"', section)
        self.assertIn("iot.device_id: smart-thermostat-01", section)
        self.assertIn("mem_limit: 64m", section)
        self.assertIn("- iot_lab", section)
        self.assertNotIn("ports:", section)

    def test_inventory_maps_metadata_ip_and_collected_telemetry(self):
        payload = json.dumps({
            "device_id": "smart-thermostat-01", "device_type": "smart_thermostat",
            "temperature_c": 22.2, "humidity_percent": 46.1,
            "timestamp": "2026-12-22T12:00:00+00:00",
        })
        inventory = device_fingerprinting.identify_devices(
            {"target": "192.0.2.0/28", "open_ports": []},
            {"host": "192.0.2.3", "port": 1883, "checks": {"subscribe": [{
                "topic": device_fingerprinting.THERMOSTAT_TOPIC, "allowed": True,
                "sample_message": {"topic": device_fingerprinting.THERMOSTAT_TOPIC, "payload": payload},
            }]}},
            device_endpoints=[{"device_id": "smart-thermostat-01", "ip_address": "192.0.2.7"}],
        )
        device = next(row for row in inventory["devices"] if row["device_type"] == "smart_thermostat")
        self.assertEqual(device["device_name"], "Smart Thermostat")
        self.assertEqual(device["ip_address"], "192.0.2.7")
        self.assertEqual(device["telemetry"]["temperature_c"], 22.2)
        self.assertIsNone(device["port"])

    def test_metadata_discovers_client_without_telemetry_or_listener(self):
        inventory = device_fingerprinting.identify_devices(
            {"target": "192.0.2.0/28", "open_ports": []}, {},
            device_endpoints=[{"device_id": "smart-thermostat-01", "ip_address": "192.0.2.7"}],
        )
        device = inventory["devices"][-1]
        self.assertEqual(device["status"], "Available")
        self.assertIsNone(device["telemetry"])
        self.assertEqual(device["device_id"], "smart-thermostat-01")


if __name__ == "__main__":
    unittest.main()
