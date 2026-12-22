import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import device_availability as da
from scanner import device_fingerprinting, scan_history

PLUG_TOPIC = "iot/smart-plug/smart-plug-01/data"
CAMERA, PLUG, SENSOR = "iot-camera-01", "smart-plug-01", "smart-sensor-01"
ALL = {CAMERA: "172.19.0.2", PLUG: "172.19.0.5", SENSOR: "172.19.0.6"}
SENSOR_PAYLOAD = {"device_id": SENSOR, "temperature": 21.5, "humidity": 40, "status": "online",
                  "timestamp": "2026-12-22T10:00:00+00:00"}


def _lab_report(number, running=ALL, broker=True, camera_answers=True, sensor_sends=True, network=True):
    """Build a lab report with the project's real inventory code."""
    ports = []
    http = []
    if CAMERA in running and camera_answers:
        ports.append({"target": running[CAMERA], "port": 8080, "protocol": "tcp", "service": {"name": "http"}})
        http.append({"target_name": "IoT Camera", "base_url": f"http://{running[CAMERA]}:8080",
                     "exposed_info": {"device_id": CAMERA, "device_name": "Simulated IoT Camera"}})
    if broker:
        ports.append({"target": "172.19.0.4", "port": 1883, "protocol": "tcp", "service": {"name": "mqtt"}})
    network_results = {"target": "172.19.0.0/16", "open_ports": ports, "summary": {"total_open_ports": len(ports)}}
    subscribe = [{"topic": "iot/sensor/data", "allowed": True, "messages_received": 0, "sample_message": None},
                 {"topic": PLUG_TOPIC, "allowed": True, "messages_received": 0, "sample_message": None}]
    if SENSOR in running and sensor_sends:
        subscribe[0].update(messages_received=1, sample_message={
            "topic": "iot/sensor/data", "payload": json.dumps(SENSOR_PAYLOAD)})
    mqtt = {"host": "172.19.0.4" if broker else "not-discovered", "port": 1883, "reachable": broker,
            "checks": {"subscribe": subscribe} if broker else {}}
    endpoints = [{"device_id": name, "ip_address": ip} for name, ip in running.items()]
    inventory = device_fingerprinting.identify_devices(network_results, mqtt, http, endpoints)
    return {
        "scan_id": f"scan-{number:03d}",
        "report_generated_at": f"2026-12-22T10:{number:02d}:00+00:00",
        "findings": [],
        "inventory": inventory,
        "evidence": {"network": network_results if network else {}, "http": http, "mqtt": mqtt,
                     "lab_endpoints": endpoints},
    }


def _local_report(number, devices=()):
    return {"scan_id": f"scan-{number:03d}", "report_generated_at": f"2026-12-22T10:{number:02d}:00+00:00",
            "findings": [], "inventory": {"devices": list(devices)},
            "evidence": {"network": {"target": "127.0.0.1", "open_ports": [], "summary": {}}}}


def _without(*names):
    return {name: ip for name, ip in ALL.items() if name not in names}


class AvailabilityCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.history = Path(self._tmp.name)

    def scan(self, report):
        scan_history.record_scan(report, self.history)
        return {item["key"]: item for item in report["availability"]["devices"]}


class TestLifecycle(AvailabilityCase):
    def test_first_scan_discovers_all_devices(self):
        report = _lab_report(1)
        devices = self.scan(report)
        self.assertEqual(set(devices), {f"id:{name}" for name in ALL} | {"name:mqtt broker"})
        self.assertTrue(all(d["availability"] == da.ONLINE and d["change"] == da.NEW for d in devices.values()))

    def test_stop_keep_and_restart_a_device(self):
        for name in ALL:
            with self.subTest(device=name), tempfile.TemporaryDirectory() as tmp:
                self.history = Path(tmp)
                self.scan(_lab_report(1))
                stopped = _lab_report(2, _without(name))
                device = self.scan(stopped)[f"id:{name}"]
                self.assertEqual((device["availability"], device["change"]), (da.OFFLINE, da.WENT_OFFLINE))
                self.assertEqual(device["last_seen"], "2026-12-22T10:01:00+00:00")
                self.assertEqual([d["device_id"] for d in stopped["inventory"]["offline_devices"]], [name])

                device = self.scan(_lab_report(3, _without(name)))[f"id:{name}"]
                self.assertEqual((device["availability"], device["change"]), (da.OFFLINE, da.UNCHANGED))
                self.assertEqual(device["offline_since"], "2026-12-22T10:02:00+00:00")

                restarted = _lab_report(4)
                device = self.scan(restarted)[f"id:{name}"]
                self.assertEqual((device["availability"], device["change"]), (da.ONLINE, da.RETURNED))
                self.assertEqual(device["was_offline_since"], "2026-12-22T10:02:00+00:00")
                self.assertEqual(device["first_seen"], "2026-12-22T10:01:00+00:00")
                self.assertEqual(restarted["inventory"]["offline_devices"], [])

                self.assertEqual(self.scan(_lab_report(5))[f"id:{name}"]["change"], da.UNCHANGED)

    def test_broker_can_go_offline_and_return(self):
        self.scan(_lab_report(1))
        devices = self.scan(_lab_report(2, broker=False))
        self.assertEqual(devices["name:mqtt broker"]["availability"], da.OFFLINE)
        # The other containers still run, so losing the broker must not mark them offline.
        for name in ALL:
            self.assertEqual(devices[f"id:{name}"]["availability"], da.ONLINE, name)
        self.assertEqual(self.scan(_lab_report(3))["name:mqtt broker"]["change"], da.RETURNED)

    def test_new_ip_after_restart_is_the_same_device(self):
        self.scan(_lab_report(1))
        moved = dict(ALL, **{CAMERA: "172.19.0.5", PLUG: "172.19.0.2"})
        report = _lab_report(2, moved)
        devices = self.scan(report)
        self.assertEqual(len(devices), 4)
        self.assertEqual(devices[f"id:{CAMERA}"]["change"], da.UNCHANGED)
        self.assertEqual(devices[f"id:{CAMERA}"]["previous_ip_address"], "172.19.0.2")
        inventory = report["change_detection"]["inventory"]
        self.assertEqual((inventory["newly_detected"], inventory["no_longer_detected"]), ([], []))
        self.assertIn("ip_address", inventory["changed"][0]["changes"])


class TestNoFalseOffline(AvailabilityCase):
    def test_silent_but_running_devices_stay_online(self):
        self.scan(_lab_report(1))
        devices = self.scan(_lab_report(2, camera_answers=False, sensor_sends=False))
        self.assertEqual(devices[f"id:{CAMERA}"]["availability"], da.ONLINE)
        self.assertEqual(devices[f"id:{SENSOR}"]["availability"], da.ONLINE)
        self.assertEqual(devices[f"id:{CAMERA}"]["device_name"], "Simulated IoT Camera")

    def test_incomplete_scan_is_unknown_and_keeps_last_state(self):
        self.scan(_lab_report(1))
        self.scan(_lab_report(2, _without(PLUG)))
        devices = self.scan(_lab_report(3, _without(PLUG, CAMERA), camera_answers=False, network=False))
        # Without network data the scope cannot be the lab, so lab records stay untouched.
        self.assertNotIn(f"id:{PLUG}", devices)
        self.assertEqual(self.scan(_lab_report(4))[f"id:{PLUG}"]["change"], da.RETURNED)

    def test_network_check_without_summary_cannot_prove_offline(self):
        self.scan(_lab_report(1))
        report = _lab_report(2, _without(PLUG))
        del report["evidence"]["network"]["summary"]
        device = self.scan(report)[f"id:{PLUG}"]
        self.assertEqual((device["availability"], device["last_confirmed"]), (da.UNKNOWN, da.ONLINE))
        self.assertIsNone(device["offline_since"])

    def test_ordinary_scan_does_not_affect_lab_devices(self):
        self.scan(_lab_report(1))
        local = _local_report(2)
        self.assertEqual(self.scan(local), {})
        self.assertTrue(local["change_detection"]["first_scan"])
        lab = _lab_report(3)
        self.assertTrue(all(d["change"] == da.UNCHANGED for d in self.scan(lab).values()))
        self.assertEqual(lab["change_detection"]["compared_to_scan_id"], "scan-001")


class TestHistoryCompatibility(AvailabilityCase):
    def test_reports_from_before_this_feature_are_replayed(self):
        old = _lab_report(1)
        del old["evidence"]["lab_endpoints"]
        (self.history / "scan-001.json").write_text(json.dumps(old), encoding="utf-8")
        device = self.scan(_lab_report(2, _without(PLUG)))[f"id:{PLUG}"]
        self.assertEqual(device["change"], da.WENT_OFFLINE)
        self.assertEqual(device["first_seen"], "2026-12-22T10:01:00+00:00")

    def test_events_and_change_detection_agree(self):
        reports = [_lab_report(1), _lab_report(2, _without(PLUG)), _lab_report(3)]
        for report in reports:
            self.scan(report)
        events = [(e["event"], e["device_id"]) for e in da.availability_events(reports[1:])]
        self.assertEqual(events, [(da.WENT_OFFLINE, PLUG), (da.RETURNED, PLUG)])
        lost = reports[1]["change_detection"]["inventory"]["no_longer_detected"]
        self.assertEqual(len(lost), 1)
        self.assertIn("Smart Plug", lost[0]["device"]["device_name"])

    def test_saved_history_contains_availability_and_malformed_data_is_tolerated(self):
        (self.history / "bad.json").write_text(json.dumps(
            {"scan_id": "bad", "findings": [], "inventory": [], "availability": "x", "evidence": None}),
            encoding="utf-8")
        self.scan(_lab_report(1))
        saved = json.loads((self.history / "scan-001.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["availability"]["summary"]["online"], 4)


if __name__ == "__main__":
    unittest.main()
