import sys
import unittest
import xml.etree.ElementTree as ET
import os
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import network_scanner
import main
from scanner import device_fingerprinting


class TestDynamicDiscovery(unittest.TestCase):
    def test_scans_only_dynamic_endpoints_and_skips_inactive_for_service_detection(self):
        discovery = ET.fromstring('''<nmaprun><host><status state="up"/><address addr="10.20.0.4" addrtype="ipv4"/></host></nmaprun>''')
        services = ET.fromstring('''<nmaprun><host><address addr="10.20.0.4" addrtype="ipv4"/><ports><port protocol="tcp" portid="9191"><state state="open"/><service name="custom" product="Thing" version="1"/></port></ports></host></nmaprun>''')
        mqtt_service = ET.fromstring('''<nmaprun><host><address addr="10.20.0.4" addrtype="ipv4"/><ports><port protocol="tcp" portid="1883"><state state="open"/><service name="mqtt" product="Mosquitto" version="2"/></port></ports></host></nmaprun>''')
        with patch.object(network_scanner, "_nmap", side_effect=[discovery, services, mqtt_service]) as run:
            result = network_scanner.scan_network(subnet="10.20.0.0/24", addresses=["10.20.0.4", "10.20.0.5"])
        self.assertEqual(run.call_args_list[0].args[0][-2:], ["10.20.0.4", "10.20.0.5"])
        self.assertEqual(run.call_args_list[1].args[0][-1], "10.20.0.4")
        self.assertEqual([h["status"] for h in result["hosts"]], ["active", "inactive"])
        mqtt_command = run.call_args_list[2].args[0]
        self.assertIn("-p", mqtt_command)
        self.assertEqual(mqtt_command[mqtt_command.index("-p") + 1], "1883")
        self.assertIn("-sT", mqtt_command)
        self.assertIn("-Pn", mqtt_command)
        self.assertNotIn("-sV", mqtt_command)
        broker = next(item for item in result["open_ports"] if item["port"] == 1883)
        self.assertEqual(broker["target"], "10.20.0.4")
        self.assertEqual(broker["service"]["name"], "mqtt")
        self.assertEqual(result["open_ports"][0]["service"]["product"], "Thing")

    def test_rejects_out_of_subnet_and_nonvalidated_targets(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            network_scanner.scan_network(subnet="10.20.0.0/24", addresses=["192.0.2.8"])
        with self.assertRaisesRegex(ValueError, "launcher-validated"):
            network_scanner.scan_network(target="192.0.2.8")

    def test_all_inactive_targets_still_returns_successful_empty_discovery(self):
        xml = ET.fromstring("<nmaprun/>")
        with patch.object(network_scanner, "_nmap", return_value=xml) as run:
            result = network_scanner.scan_network(subnet="10.20.0.0/24", addresses=["10.20.0.4"])
        run.assert_called_once()
        self.assertEqual(result["active_hosts"], [])
        self.assertEqual(result["open_ports"], [])

    def test_unknown_service_is_checked_as_http_only_when_nmap_identifies_http(self):
        targets, broker = main._service_targets({"target": "10.20.0.0/24", "open_ports": [
            {"target": "10.20.0.4", "port": 9191, "service": {"name": "http", "product": "Thing"}},
            {"target": "10.20.0.5", "port": 9444, "service": {"name": "unknown"}},
            {"target": "10.20.0.6", "port": 2999, "service": {"name": "mqtt"}},
        ]})
        self.assertEqual(len(targets), 1)
        self.assertIn("10.20.0.4:9191", targets[0]["base_url"])
        self.assertEqual(broker, ("10.20.0.6", 2999))
        inventory = device_fingerprinting.identify_devices({"target": "10.20.0.0/24", "open_ports": [
            {"target": "10.20.0.4", "port": 9191, "protocol": "tcp",
             "service": {"name": "http", "product": "Thing", "version": "1"}}
        ]})
        self.assertEqual(inventory["devices"][0]["device_name"], "Unknown Device")
        self.assertEqual(inventory["devices"][0]["ip_address"], "10.20.0.4")

    def _run_dynamic_workflow(self, open_ports, mqtt_result=None):
        from unittest.mock import Mock
        from scanner import container_probe, http_scanner, mqtt_scanner, report_generator, scan_history

        network = {"target": "10.20.0.0/24", "open_ports": open_ports,
                   "summary": {"total_open_ports": len(open_ports)}}
        report = {}
        mqtt_call = Mock(return_value=mqtt_result or {})
        with (
            patch.dict(os.environ, {"IOT_LAB_SUBNET": "10.20.0.0/24", "IOT_LAB_ADDRESSES": '["10.20.0.4", "10.20.0.5"]'}),
            patch.object(
                container_probe,
                "validate_runtime_network",
                return_value=(
                    "10.20.0.0/24",
                    ("10.20.0.4", "10.20.0.5"),
                    ({"device_id": "unrelated", "ip_address": "10.20.0.4"},
                     {"device_id": "smart-sensor-01", "ip_address": "10.20.0.5"}),
                ),
            ),
            patch.object(network_scanner, "scan_network", return_value=network),
            patch.object(network_scanner, "print_summary"),
            patch.object(http_scanner, "scan_all_devices", return_value=[]),
            patch.object(http_scanner, "print_summary"),
            patch.object(mqtt_scanner, "scan_mqtt_broker", mqtt_call),
            patch.object(mqtt_scanner, "print_summary"),
            patch.object(main.baseline_checker, "evaluate_baseline", return_value={}),
            patch.object(main.baseline_checker, "print_baseline"),
            patch.object(report_generator, "generate_report", return_value=report) as generate,
            patch.object(scan_history, "record_scan", return_value=report),
            patch.object(report_generator, "save_report", return_value=Path("report.json")),
        ):
            result = main._run_scan_workflow()
        return mqtt_call, generate, result

    def test_dynamic_broker_endpoint_is_passed_to_mqtt_scanner_and_sensor_is_identified(self):
        payload = '{"device_id":"smart-sensor-01","temperature":22.5,"humidity":45.0,"status":"online","timestamp":"2026-12-21T12:00:00+00:00"}'
        mqtt = {"host": "10.20.0.4", "port": 1883, "reachable": True,
                "checks": {"subscribe": [{"topic": "iot/sensor/data", "allowed": True,
                                             "sample_message": {"topic": "iot/sensor/data", "payload": payload}}]},
                "findings": []}
        ports = [{"target": "10.20.0.4", "port": 1883, "protocol": "tcp",
                  "service": {"name": "mqtt", "product": "Mosquitto", "version": "2"}}]
        mqtt_call, generate, _ = self._run_dynamic_workflow(ports, mqtt)
        mqtt_call.assert_called_once_with(host="10.20.0.4", port=1883, listen_seconds=6)
        inventory = generate.call_args.kwargs["inventory"]
        sensor = next(device for device in inventory["devices"] if device["device_type"] == "IoT Sensor")
        broker = next(device for device in inventory["devices"] if device["device_name"] == "MQTT Broker")
        self.assertEqual(broker["device_name"], "MQTT Broker")
        self.assertEqual(sensor["device_id"], "smart-sensor-01")
        self.assertEqual(sensor["status"], "Available")
        self.assertEqual(sensor["ip_address"], "10.20.0.5")
        self.assertEqual(sensor["protocol"], "MQTT")
        self.assertIsNone(sensor["port"])
        self.assertEqual(broker["port"], 1883)
        self.assertNotEqual(sensor["ip_address"], broker["ip_address"])
        self.assertEqual(sensor["associated_device"], "MQTT Broker (10.20.0.4:1883)")

    def test_missing_broker_evidence_never_calls_mqtt_scanner_with_none(self):
        mqtt_call, generate, _ = self._run_dynamic_workflow([])
        mqtt_call.assert_not_called()
        target = generate.call_args.kwargs["scan_metadata"]["mqtt"]["target"]
        self.assertEqual(target, "not-discovered:1883")
        self.assertNotIn("None", target)


if __name__ == "__main__":
    unittest.main()
