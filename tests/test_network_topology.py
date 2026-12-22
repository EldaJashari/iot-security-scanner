import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "tests")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from scanner import network_topology as nt
from scanner import scan_history
import test_device_availability as lab

GATEWAY = "iot-gateway-01"
RUNNING = dict(lab.ALL, **{GATEWAY: "172.19.0.3"})


def _report(number=1, running=None, config=None, listed=None, **options):
    """Lab report that also contains the gateway and its HTTP responses."""
    running = RUNNING if running is None else running
    report = lab._lab_report(number, running, **options)
    if GATEWAY in running:
        ip = running[GATEWAY]
        report["evidence"]["network"]["open_ports"].append(
            {"target": ip, "port": 8081, "protocol": "tcp", "service": {"name": "http"}})
        report["inventory"]["devices"].append({
            "device_name": "Simulated IoT Gateway", "device_type": "IoT Gateway", "device_id": GATEWAY,
            "ip_address": ip, "port": 8081, "protocol": "tcp", "service": "http", "status": "Reachable"})
        report["evidence"]["http"].append({
            "target_name": "IoT Gateway", "base_url": f"http://{ip}:8081", "exposed_info": {"device_id": GATEWAY},
            "endpoints": [
                {"path": "/config", "data": config if config is not None else
                    {"mqtt_broker": "mosquitto", "mqtt_port": 1883}},
                {"path": "/devices", "data": {"connected_devices": listed if listed is not None else [
                    {"device_id": lab.SENSOR, "protocol": "MQTT", "status": "online"},
                    {"device_id": lab.CAMERA, "protocol": "HTTP", "status": "online"}]}},
                {"path": "/snapshot", "data": None},
            ]})
    return report


def _links(topology):
    return {(link["source"], link["target"], link["protocol"]): link for link in topology["links"]}


def _id(name):
    return f"id:{name}"


BROKER = "name:mqtt broker"


class TestLinks(unittest.TestCase):
    def test_captured_message_is_a_confirmed_link_with_evidence(self):
        link = _links(nt.build_topology(_report()))[(_id(lab.SENSOR), BROKER, "MQTT")]
        self.assertEqual(link["status"], nt.CONFIRMED)
        self.assertEqual(link["evidence"][0]["topic"], "iot/sensor/data")
        self.assertEqual(link["evidence"][0]["message_timestamp"], lab.SENSOR_PAYLOAD["timestamp"])

    def test_silent_mqtt_client_is_only_inferred(self):
        link = _links(nt.build_topology(_report()))[(_id(lab.PLUG), BROKER, "MQTT")]
        self.assertEqual(link["status"], nt.INFERRED)

    def test_gateway_claims_are_inferred_and_name_the_endpoint(self):
        links = _links(nt.build_topology(_report()))
        for target, protocol, path in ((BROKER, "MQTT", "/config"), (_id(lab.SENSOR), "MQTT", "/devices"),
                                       (_id(lab.CAMERA), "HTTP", "/devices")):
            link = links[(_id(GATEWAY), target, protocol)]
            self.assertEqual(link["status"], nt.INFERRED)
            self.assertEqual(link["evidence"][0]["endpoint"], path)

    def test_discovery_alone_creates_no_link(self):
        running = {name: ip for name, ip in RUNNING.items() if name != GATEWAY}
        topology = nt.build_topology(_report(running=running))
        self.assertFalse(any(_id(lab.CAMERA) in key for key in _links(topology)))
        self.assertEqual(topology["summary"]["devices_without_links"], 1)

    def test_every_link_has_a_reason_and_evidence(self):
        for link in nt.build_topology(_report())["links"]:
            self.assertTrue(link["reasons"] and link["evidence"], link)

    def test_unknown_or_mismatched_claims_are_reported_but_not_drawn(self):
        topology = nt.build_topology(_report(
            config={"mqtt_broker": "10.9.9.9", "mqtt_port": 1883}, listed=[{"device_id": "ghost-01"}, "bad"]))
        self.assertFalse(any(key[0] == _id(GATEWAY) for key in _links(topology)))
        claims = [item["claim"] for item in topology["unresolved_claims"]]
        self.assertIn("MQTT broker 10.9.9.9:1883", claims)
        self.assertIn("Connected device ghost-01", claims)

    def test_no_broker_means_no_mqtt_links_to_it(self):
        topology = nt.build_topology(_report(broker=False))
        self.assertFalse(any(link["status"] == nt.CONFIRMED for link in topology["links"]))

    def test_message_from_unknown_device_is_ignored(self):
        report = _report()
        report["evidence"]["mqtt"]["checks"]["wildcard_subscribe"] = {
            "sample_message": {"topic": "x", "payload": '{"device_id": "ghost-01"}'}}
        self.assertEqual(len(_links(nt.build_topology(report))), len(_links(nt.build_topology(_report()))))


class TestReportIntegration(unittest.TestCase):
    def test_offline_device_stays_visible_without_confirmed_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan_history.record_scan(_report(1), tmp)
            second = _report(2, {n: ip for n, ip in RUNNING.items() if n != lab.SENSOR})
            scan_history.record_scan(second, tmp)
            saved = json.loads((Path(tmp) / "scan-002.json").read_text(encoding="utf-8"))
        nodes = {node["id"]: node for node in saved["topology"]["nodes"]}
        self.assertEqual(nodes[_id(lab.SENSOR)]["availability"], "Offline")
        links = _links(saved["topology"])
        self.assertNotIn((_id(lab.SENSOR), BROKER, "MQTT"), links)
        self.assertIn("offline", links[(_id(GATEWAY), _id(lab.SENSOR), "MQTT")]["reasons"][0])

    def test_empty_and_malformed_reports(self):
        for report in ({}, {"evidence": None, "inventory": []}, {"evidence": {"mqtt": {"checks": {"subscribe": [1]}},
                       "http": [None, {"base_url": "http://[bad", "endpoints": "x"}]}}):
            topology = nt.build_topology(report)
            self.assertEqual(topology["links"], [])
            ET.fromstring(nt.render_svg(topology))


class TestDrawing(unittest.TestCase):
    def test_confirmed_is_solid_and_inferred_is_dashed(self):
        topology = nt.build_topology(_report())
        root = ET.fromstring(nt.render_svg(topology))
        lines = [item for item in root.iter("{http://www.w3.org/2000/svg}line") if item.get("marker-end")]
        dashed = sum(1 for item in lines if item.get("stroke-dasharray"))
        self.assertEqual(len(lines) - dashed, topology["summary"]["confirmed_links"])
        self.assertEqual(dashed, topology["summary"]["inferred_links"])

    def test_device_supplied_text_is_escaped(self):
        topology = nt.build_topology(_report())
        topology["nodes"][0]["label"] = "<script>&\x00"
        svg = nt.render_svg(topology)
        ET.fromstring(svg)
        self.assertNotIn("<script>", svg)

    def test_positions_do_not_change_when_a_device_changes_status(self):
        topology = nt.build_topology(_report())
        changed = dict(topology, nodes=list(reversed(topology["nodes"])))
        order = [node["id"] for node in nt._ring_order(topology["nodes"], topology["links"])]
        self.assertEqual(order, [node["id"] for node in nt._ring_order(changed["nodes"], topology["links"])])


if __name__ == "__main__":
    unittest.main()
