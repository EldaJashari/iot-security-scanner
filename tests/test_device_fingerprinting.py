import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import device_fingerprinting


def _network_results():
    return {
        "target": "127.0.0.1",
        "open_ports": [
            {"port": 1883, "protocol": "tcp", "service": {"name": "mqtt", "product": "Mosquitto", "version": "2"}},
            {"port": 8080, "protocol": "tcp", "service": {"name": "http", "product": None, "version": None}},
            {"port": 8081, "protocol": "tcp", "service": {"name": "http", "product": None, "version": None}},
        ],
    }


def _http_results():
    return [
        {"target_name": "IoT Camera", "exposed_info": {"device_id": "iot-camera-01"}},
        {"target_name": "IoT Gateway", "exposed_info": {"device_id": "iot-gateway-01"}},
    ]


def _mqtt_results(payload=None, topic="iot/sensor/data"):
    subscription = {"topic": topic, "allowed": True, "sample_message": None}
    if payload is not None:
        subscription["sample_message"] = {"topic": topic, "payload": payload}
    return {"checks": {"subscribe": [subscription]}}


def _telemetry(**overrides):
    message = {
        "device_id": "smart-sensor-01",
        "temperature": 23.75,
        "humidity": 48.2,
        "status": "online",
        "timestamp": "2026-12-18T10:30:00+00:00",
    }
    message.update(overrides)
    return json.dumps(message)


class TestDeviceFingerprinting(unittest.TestCase):
    def _new_device_inventory(self, device_id, value, topic=None, endpoints=()):
        expected_topic = device_fingerprinting.NEW_DEVICES[device_id][2]
        mqtt = _mqtt_results(json.dumps(value), topic or expected_topic)
        return device_fingerprinting.identify_devices(
            {"target": "127.0.0.1", "open_ports": []}, mqtt, device_endpoints=endpoints
        )

    def _new_device_payload(self, device_id):
        kind = device_fingerprinting.NEW_DEVICES[device_id][1]
        base = {"device_id": device_id, "device_type": kind,
                "timestamp": "2026-12-18T10:30:00+00:00"}
        if device_id == "smart-door-lock-01": base["state"] = "locked"
        elif device_id == "smart-plug-01": base.update(state="off", power_w=0.0)
        else: base.update(motion_detected=False, occupancy="unoccupied", event="area_clear")
        return base

    def test_new_devices_accept_valid_exact_identity_topic_and_schema(self):
        for device_id in device_fingerprinting.NEW_DEVICES:
            with self.subTest(device_id=device_id):
                value = self._new_device_payload(device_id)
                inventory = self._new_device_inventory(device_id, value)
                row = next(row for row in inventory["devices"] if row["device_type"] == value["device_type"])
                self.assertEqual(row["telemetry"], value)
                self.assertIsNone(row["device_id"])  # Telemetry alone does not establish Docker presence.

    def test_new_device_wrong_topic_or_device_identity_is_rejected(self):
        for device_id in device_fingerprinting.NEW_DEVICES:
            value = self._new_device_payload(device_id)
            cases = ((value, "iot/wrong/topic"),
                     ({**value, "device_id": "another-device"}, None),
                     ({**value, "device_type": "wrong_type"}, None),
                     ("not json", None))
            for payload, topic in cases:
                with self.subTest(device_id=device_id, topic=topic, payload=payload):
                    inventory = self._new_device_inventory(device_id, payload, topic)
                    rows = [row for row in inventory["devices"] if row["device_type"] ==
                            device_fingerprinting.NEW_DEVICES[device_id][1]]
                    # Without authoritative Docker metadata, rejected telemetry
                    # must not invent an inventory row.
                    self.assertEqual(rows, [])

    def test_new_device_missing_fields_and_invalid_values_are_rejected(self):
        for device_id in device_fingerprinting.NEW_DEVICES:
            base = self._new_device_payload(device_id)
            if device_id == "smart-door-lock-01":
                invalid = ({**base, "state": "jammed"},)
            elif device_id == "smart-plug-01":
                invalid = ({**base, "state": "broken"}, {**base, "power_w": -1},
                           {**base, "power_w": "0"}, {key: val for key, val in base.items() if key != "power_w"})
            else:
                invalid = ({**base, "motion_detected": "false"}, {**base, "occupancy": "unknown"},
                           {**base, "event": "unknown"}, {key: val for key, val in base.items() if key != "event"},
                           {**base, "motion_detected": True, "occupancy": "unoccupied"})
            for value in invalid:
                with self.subTest(device_id=device_id, value=value):
                    inventory = self._new_device_inventory(device_id, value)
                    rows = [row for row in inventory["devices"] if row["device_type"] ==
                            device_fingerprinting.NEW_DEVICES[device_id][1]]
                    self.assertEqual(rows, [])

                    # Docker metadata establishes the asset independently, but
                    # invalid MQTT data must still be rejected as telemetry.
                    identified = self._new_device_inventory(
                        device_id, value,
                        endpoints=[{"device_id": device_id, "ip_address": "192.0.2.20"}],
                    )
                    identified_rows = [row for row in identified["devices"] if row["device_id"] == device_id]
                    self.assertEqual(len(identified_rows), 1)
                    self.assertIsNone(identified_rows[0]["telemetry"])

    def test_docker_identity_and_telemetry_make_one_inventory_row_per_device(self):
        for device_id in device_fingerprinting.NEW_DEVICES:
            value = self._new_device_payload(device_id)
            inventory = self._new_device_inventory(
                device_id, value, endpoints=[{"device_id": device_id, "ip_address": "192.0.2.20"}]
            )
            rows = [row for row in inventory["devices"] if row["device_id"] == device_id]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["telemetry"], value)

    def test_identifies_mqtt_broker(self):
        inventory = device_fingerprinting.identify_devices(_network_results())
        broker = next(d for d in inventory["devices"] if d["port"] == 1883)
        self.assertEqual(broker["device_name"], "MQTT Broker")
        self.assertEqual(broker["product"], "Mosquitto")

    def test_identifies_camera_and_gateway(self):
        inventory = device_fingerprinting.identify_devices(
            _network_results(), http_results=_http_results()
        )
        by_port = {d["port"]: d for d in inventory["devices"] if d["port"] is not None}
        self.assertEqual(by_port[8080]["device_name"], "IoT Camera")
        self.assertEqual(by_port[8081]["device_name"], "IoT Gateway")
        self.assertEqual(by_port[8080]["device_id"], "iot-camera-01")
        self.assertEqual(by_port[8081]["device_id"], "iot-gateway-01")

    def test_missing_http_identity_evidence_is_not_invented(self):
        inventory = device_fingerprinting.identify_devices(_network_results())
        by_port = {d["port"]: d for d in inventory["devices"] if d["port"] is not None}
        self.assertIsNone(by_port[8080]["device_id"])
        self.assertIsNone(by_port[8081]["device_id"])
        self.assertIsNone(by_port[1883]["device_id"])

    def test_identifies_sensor_from_valid_telemetry_capture(self):
        inventory = device_fingerprinting.identify_devices(
            _network_results(), _mqtt_results(_telemetry())
        )
        sensor = inventory["devices"][-1]
        self.assertEqual(sensor["device_id"], "smart-sensor-01")
        self.assertEqual(sensor["device_type"], "IoT Sensor")
        self.assertEqual(sensor["protocol"], "MQTT")
        self.assertEqual(sensor["status"], "Available")
        self.assertEqual(sensor["associated_device"], "MQTT Broker (127.0.0.1:1883)")

    def test_sensor_association_uses_dynamic_mqtt_endpoint_when_available(self):
        mqtt = _mqtt_results(_telemetry())
        mqtt.update({"host": "10.20.0.9", "port": 2883})
        inventory = device_fingerprinting.identify_devices(_network_results(), mqtt)
        self.assertEqual(
            inventory["devices"][-1]["associated_device"],
            "MQTT Broker (10.20.0.9:2883)",
        )

    def test_sensor_ip_matches_exact_docker_identity_and_stays_separate_from_broker(self):
        inventory = device_fingerprinting.identify_devices(
            _network_results(), _mqtt_results(_telemetry()),
            device_endpoints=[
                {"device_id": "smart-sensor-01", "ip_address": "10.30.0.7"},
                {"device_id": "mqtt-broker", "ip_address": "10.30.0.8"},
            ],
        )
        sensor = next(d for d in inventory["devices"] if d["device_name"] == "Smart Sensor")
        broker = next(d for d in inventory["devices"] if d["device_name"] == "MQTT Broker")
        self.assertEqual(sensor["ip_address"], "10.30.0.7")
        self.assertIsNone(sensor["port"])
        self.assertEqual(broker["ip_address"], "127.0.0.1")
        self.assertEqual(broker["port"], 1883)

    def test_dynamic_smart_sensor_mapping_is_label_and_order_independent(self):
        endpoints = [
            {"device_id": "mqtt-broker", "ip_address": "192.0.2.6"},
            {"device_id": "smart-sensor-01", "ip_address": "192.0.2.5"},
        ]
        for ordered in (endpoints, list(reversed(endpoints))):
            inventory = device_fingerprinting.identify_devices(
                _network_results(), _mqtt_results(_telemetry()), device_endpoints=ordered
            )
            sensor = next(d for d in inventory["devices"] if d["device_id"] == "smart-sensor-01")
            broker = next(d for d in inventory["devices"] if d["device_name"] == "MQTT Broker")
            self.assertEqual(sensor["ip_address"], "192.0.2.5")
            self.assertEqual(sensor["protocol"], "MQTT")
            self.assertIsNone(sensor["port"])
            self.assertEqual(broker["port"], 1883)
            self.assertNotEqual(sensor["ip_address"], broker["ip_address"])

    def test_sensor_ip_is_null_for_mismatched_missing_or_ambiguous_labels(self):
        cases = (
            [{"device_id": "other", "ip_address": "10.30.0.7"}],
            [],
            [{"device_id": "smart-sensor-01", "ip_address": "10.30.0.7"},
             {"device_id": "smart-sensor-01", "ip_address": "10.30.0.8"}],
        )
        for endpoints in cases:
            with self.subTest(endpoints=endpoints):
                inventory = device_fingerprinting.identify_devices(
                    _network_results(), _mqtt_results(_telemetry()), device_endpoints=endpoints
                )
                self.assertIsNone(inventory["devices"][-1]["ip_address"])

    def test_invalid_json_is_not_detected(self):
        inventory = device_fingerprinting.identify_devices(
            _network_results(), _mqtt_results("{not json")
        )
        self.assertEqual(inventory["devices"][-1]["status"], "Not detected")

    def test_missing_or_empty_device_id_is_not_detected(self):
        for payload in (_telemetry(device_id=None), _telemetry(device_id="  ")):
            with self.subTest(payload=payload):
                inventory = device_fingerprinting.identify_devices(
                    _network_results(), _mqtt_results(payload)
                )
                sensor = inventory["devices"][-1]
                self.assertEqual(sensor["status"], "Not detected")
                self.assertIsNone(sensor["device_id"])

    def test_incomplete_or_invalid_sensor_structure_is_not_detected(self):
        for overrides in (
            {"temperature": "23.75"},
            {"humidity": None},
            {"status": "offline"},
            {"timestamp": "not-a-timestamp"},
        ):
            with self.subTest(overrides=overrides):
                inventory = device_fingerprinting.identify_devices(
                    _network_results(), _mqtt_results(_telemetry(**overrides))
                )
                self.assertEqual(inventory["devices"][-1]["status"], "Not detected")

    def test_no_telemetry_within_observation_is_not_detected(self):
        inventory = device_fingerprinting.identify_devices(
            _network_results(), _mqtt_results()
        )
        self.assertEqual(inventory["devices"][-1]["status"], "Not detected")
        self.assertIsNone(inventory["devices"][-1]["device_id"])

    def test_sensor_is_not_counted_as_a_listening_port(self):
        network = _network_results()
        inventory = device_fingerprinting.identify_devices(
            network, _mqtt_results(_telemetry())
        )
        sensor = inventory["devices"][-1]
        self.assertEqual(len(network["open_ports"]), 3)
        self.assertIsNone(sensor["port"])
        self.assertEqual(inventory["total_devices"], 4)


if __name__ == "__main__":
    unittest.main()
