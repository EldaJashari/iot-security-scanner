import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import docker_launcher
from scanner import container_probe
from scanner import device_fingerprinting


def _network(**overrides):
    metadata = {
        "Name": "iot-security-lab",
        "Id": "network-id",
        "Driver": "bridge",
        "Internal": True,
        "IPAM": {"Config": [{"Subnet": "192.0.2.0/28"}]},
        "Containers": {
            "id-b": {"Name": "container-b", "IPv4Address": "192.0.2.3/28"},
            "id-a": {"Name": "container-a", "IPv4Address": "192.0.2.2/28"},
        },
    }
    metadata.update(overrides)
    return metadata


class TestNetworkMetadataValidation(unittest.TestCase):
    def test_extracts_dynamic_subnet_and_sorted_connected_addresses(self):
        network = docker_launcher.validate_network_metadata(_network())
        self.assertEqual(network.name, "iot-security-lab")
        self.assertEqual(network.subnet, "192.0.2.0/28")
        self.assertEqual(network.addresses, ("192.0.2.2", "192.0.2.3"))

    def test_endpoint_metadata_keeps_container_ids_for_later_label_lookup(self):
        network = docker_launcher.validate_network_metadata(_network())
        self.assertEqual(network.addresses, ("192.0.2.2", "192.0.2.3"))
        self.assertEqual(set(_network()["Containers"]), {"id-a", "id-b"})

    def test_rejects_wrong_network_name(self):
        with self.assertRaisesRegex(docker_launcher.DockerNetworkValidationError, "Expected Docker network"):
            docker_launcher.validate_network_metadata(_network(Name="bridge"))

    def test_rejects_non_bridge_or_non_internal_network(self):
        for changes in ({"Driver": "overlay"}, {"Internal": False}):
            with self.subTest(changes=changes), self.assertRaises(docker_launcher.DockerNetworkValidationError):
                docker_launcher.validate_network_metadata(_network(**changes))

    def test_rejects_missing_or_ambiguous_ipv4_subnet(self):
        for configs in ([], [{"Subnet": "192.0.2.0/28"}, {"Subnet": "198.51.100.0/24"}]):
            with self.subTest(configs=configs), self.assertRaises(docker_launcher.DockerNetworkValidationError):
                docker_launcher.validate_network_metadata(_network(IPAM={"Config": configs}))

    def test_rejects_endpoint_outside_subnet_or_without_ipv4(self):
        cases = (
            {"container": {"IPv4Address": "198.51.100.8/24"}},
            {"container": {"IPv4Address": ""}},
            {"container": {"IPv4Address": "2001:db8::1/64"}},
        )
        for containers in cases:
            with self.subTest(containers=containers), self.assertRaises(docker_launcher.DockerNetworkValidationError):
                docker_launcher.validate_network_metadata(_network(Containers=containers))

    def test_rejects_empty_endpoint_list(self):
        with self.assertRaisesRegex(docker_launcher.DockerNetworkValidationError, "No connected containers"):
            docker_launcher.validate_network_metadata(_network(Containers={}))


class TestDockerInspection(unittest.TestCase):
    @patch.object(docker_launcher.subprocess, "run")
    def test_inspects_exact_named_network_and_parses_metadata(self, run):
        run.side_effect = [
            Mock(returncode=0, stdout=json.dumps([_network()]), stderr=""),
            Mock(returncode=0, stdout=json.dumps([{
                "Id": "id-b", "Config": {"Labels": {}},
            }]), stderr=""),
            Mock(returncode=0, stdout=json.dumps([{
                "Id": "id-a", "Config": {"Labels": {"iot.device_id": "smart-sensor-01"}},
            }]), stderr=""),
        ]
        result = docker_launcher.inspect_lab_network()
        self.assertEqual(run.call_count, 3)
        self.assertEqual(run.call_args_list[0].args[0], ["docker", "network", "inspect", "iot-security-lab"])
        self.assertEqual(result.subnet, "192.0.2.0/28")
        self.assertEqual(result.device_endpoints, ({"device_id": "smart-sensor-01", "ip_address": "192.0.2.2"},))

    @patch.object(docker_launcher.subprocess, "run")
    def test_missing_container_labels_do_not_create_identity_endpoints(self, run):
        run.side_effect = [
            Mock(returncode=0, stdout=json.dumps([_network()]), stderr=""),
            Mock(returncode=0, stdout=json.dumps([
                {"Id": "id-b", "Config": {"Labels": {"iot.device_id": "other-device"}}},
            ]), stderr=""),
            Mock(returncode=0, stdout=json.dumps([
                {"Id": "id-a", "Config": {"Labels": {}}},
            ]), stderr=""),
        ]
        result = docker_launcher.inspect_lab_network()
        self.assertEqual(result.device_endpoints, ({"device_id": "other-device", "ip_address": "192.0.2.3"},))

    @patch.object(docker_launcher.subprocess, "run")
    def test_stale_endpoint_inspect_does_not_discard_sensor_label_mapping(self, run):
        # A removed container can remain visible briefly in network inspection.
        # Batch `docker inspect` then fails as a whole; each endpoint must be
        # isolated so the live sensor still contributes its exact label/IP pair.
        run.side_effect = [
            Mock(returncode=0, stdout=json.dumps([_network()]), stderr=""),
            Mock(returncode=1, stdout="", stderr="No such object: id-b"),
            Mock(returncode=0, stdout=json.dumps([{
                "Id": "id-a", "Config": {"Labels": {"iot.device_id": "smart-sensor-01"}},
            }]), stderr=""),
        ]
        result = docker_launcher.inspect_lab_network()
        self.assertEqual(result.device_endpoints, (
            {"device_id": "smart-sensor-01", "ip_address": "192.0.2.2"},
        ))
        self.assertEqual(run.call_args_list[1].args[0], ["docker", "inspect", "id-b"])
        self.assertEqual(run.call_args_list[2].args[0], ["docker", "inspect", "id-a"])

        telemetry = json.dumps({
            "device_id": "smart-sensor-01", "temperature": 22.5, "humidity": 45,
            "status": "online", "timestamp": "2026-12-22T00:00:00+00:00",
        })
        inventory = device_fingerprinting.identify_devices(
            {"target": "192.0.2.0/28", "open_ports": [{
                "target": "192.0.2.3", "port": 1883, "protocol": "tcp",
                "service": {"name": "mqtt", "product": "Mosquitto", "version": "2"},
            }]},
            {"host": "192.0.2.3", "port": 1883, "checks": {"subscribe": [{
                "topic": "iot/sensor/data", "allowed": True,
                "sample_message": {"topic": "iot/sensor/data", "payload": telemetry},
            }]}},
            device_endpoints=result.device_endpoints,
        )
        sensor = next(item for item in inventory["devices"] if item["device_type"] == "IoT Sensor")
        self.assertEqual(sensor["device_id"], "smart-sensor-01")
        self.assertEqual(sensor["ip_address"], "192.0.2.2")
        self.assertIsNone(sensor["port"])
        self.assertEqual(sensor["associated_device"], "MQTT Broker (192.0.2.3:1883)")

    @patch.object(docker_launcher.subprocess, "run")
    def test_reports_docker_inspection_failure(self, run):
        run.return_value = Mock(returncode=1, stdout="", stderr="network not found")
        with self.assertRaisesRegex(RuntimeError, "network not found"):
            docker_launcher.inspect_lab_network()


class TestContainerRuntimeValidation(unittest.TestCase):
    @patch.object(container_probe.subprocess, "run")
    def test_checks_container_interface_and_route_against_launcher_metadata(self, run):
        run.side_effect = [
            Mock(stdout=json.dumps([{
                "ifname": "eth0",
                "addr_info": [{"family": "inet", "local": "192.0.2.5", "prefixlen": 28}],
            }])),
            Mock(stdout=json.dumps([{"dst": "192.0.2.0/28", "dev": "eth0"}])),
        ]
        metadata = {
            "IOT_LAB_NETWORK_NAME": "iot-security-lab",
            "IOT_LAB_NETWORK_ID": "network-id",
            "IOT_LAB_INTERNAL": "true",
            "IOT_LAB_SUBNET": "192.0.2.0/28",
            "IOT_LAB_ADDRESSES": '["192.0.2.2", "192.0.2.3"]',
            "IOT_LAB_DEVICE_ENDPOINTS": '[{"device_id":"smart-sensor-01","ip_address":"192.0.2.2"}]',
        }
        with patch.dict("os.environ", metadata, clear=False):
            subnet, addresses, endpoints = container_probe.validate_runtime_network()
        self.assertEqual(str(subnet), "192.0.2.0/28")
        self.assertEqual(addresses, ("192.0.2.2", "192.0.2.3"))
        self.assertEqual(endpoints[0]["device_id"], "smart-sensor-01")
        self.assertEqual(run.call_count, 2)

    @patch.object(container_probe.subprocess, "run")
    def test_rejects_out_of_subnet_address_before_interface_probe(self, run):
        metadata = {
            "IOT_LAB_NETWORK_NAME": "iot-security-lab",
            "IOT_LAB_NETWORK_ID": "network-id",
            "IOT_LAB_INTERNAL": "true",
            "IOT_LAB_SUBNET": "192.0.2.0/28",
            "IOT_LAB_ADDRESSES": '["198.51.100.4"]',
            "IOT_LAB_DEVICE_ENDPOINTS": "[]",
        }
        with patch.dict("os.environ", metadata, clear=False):
            with self.assertRaisesRegex(RuntimeError, "outside the validated lab subnet"):
                container_probe.validate_runtime_network()
        run.assert_not_called()

    @patch.object(container_probe.socket, "create_connection")
    def test_probes_only_configured_lab_addresses_and_expected_service_ports(self, connect):
        result = container_probe.probe_services(("192.0.2.2", "192.0.2.3"))
        self.assertEqual(len(result["connections"]), 6)
        self.assertEqual(connect.call_count, 6)
        self.assertEqual(
            {call.args[0] for call in connect.call_args_list},
            {(address, port) for address in ("192.0.2.2", "192.0.2.3") for port in (1883, 8080, 8081)},
        )

    @patch.object(container_probe.socket, "create_connection")
    def test_requires_each_existing_service_port_to_respond(self, connect):
        connect.side_effect = [OSError("closed")] * 3
        with self.assertRaisesRegex(RuntimeError, "expected TCP port 1883"):
            container_probe.probe_services(("192.0.2.2",))


class TestOnDemandComposeLaunch(unittest.TestCase):
    @patch.object(docker_launcher, "_run_compose")
    @patch.object(docker_launcher, "inspect_lab_network")
    def test_scan_passes_dynamic_sensor_endpoint_and_returns_report_metadata(self, inspect, compose):
        inspect.return_value = docker_launcher.LabNetwork(
            name="iot-security-lab", network_id="network-id", subnet="192.0.2.0/28",
            addresses=("192.0.2.2", "192.0.2.3", "192.0.2.5"),
            device_endpoints=({"device_id": "smart-sensor-01", "ip_address": "192.0.2.5"},),
        )
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "generated" / "scan.json"
            report_path.parent.mkdir()
            persisted = {"scan_id": "scan-1", "findings": [], "inventory": {
                "devices": [{"device_name": "Smart Sensor", "device_id": "smart-sensor-01",
                             "ip_address": "192.0.2.5", "protocol": "MQTT", "port": None},
                            {"device_name": "MQTT Broker", "ip_address": "192.0.2.3",
                             "protocol": "MQTT", "port": 1883}]}}
            report = {**persisted, "report_path": "/app/reports/generated/scan.json"}
            report_path.write_text(json.dumps(persisted), encoding="utf-8")
            compose.side_effect = [Mock(stdout="", stderr="", returncode=0),
                                   Mock(stdout="progress\n" + json.dumps(report) + "\n",
                                        stderr="", returncode=0)]
            with patch.object(docker_launcher, "REPORTS_DIR", Path(tmp)):
                result = docker_launcher.run_container_scan()
        command = compose.call_args_list[1].args[0]
        endpoint_arg = next(item for item in command if item.startswith("IOT_LAB_DEVICE_ENDPOINTS="))
        self.assertIn('"device_id": "smart-sensor-01"', endpoint_arg)
        self.assertIn('"ip_address": "192.0.2.5"', endpoint_arg)
        sensor = next(item for item in result["inventory"]["devices"] if item["device_id"] == "smart-sensor-01")
        broker = next(item for item in result["inventory"]["devices"] if item["device_name"] == "MQTT Broker")
        self.assertEqual(sensor["ip_address"], "192.0.2.5")
        self.assertEqual(sensor["protocol"], "MQTT")
        self.assertIsNone(sensor["port"])
        self.assertEqual(broker["port"], 1883)
        self.assertEqual(result["report_path"], str(report_path))
        self.assertEqual(result["container_report_path"], "/app/reports/generated/scan.json")

    def test_report_path_translation_and_bad_report_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "generated" / "nested" / "a.json"
            self.assertEqual(docker_launcher.resolve_host_report_path(
                "/app/reports/generated/nested/a.json", root), nested.resolve())
            for path in ("/tmp/a.json", "/app/reports/../secret.json", ""):
                with self.subTest(path=path), self.assertRaises(RuntimeError):
                    docker_launcher.resolve_host_report_path(path, root)
            bad = root / "bad.json"
            bad.write_text("{bad", encoding="utf-8")
            with patch.object(docker_launcher, "REPORTS_DIR", root):
                with self.assertRaisesRegex(RuntimeError, "missing, inaccessible, or malformed"):
                    docker_launcher._load_host_report("/app/reports/missing.json", "scan-1")
                with self.assertRaisesRegex(RuntimeError, "missing, inaccessible, or malformed"):
                    docker_launcher._load_host_report("/app/reports/bad.json", "scan-1")
                incomplete = root / "incomplete.json"
                incomplete.write_text(json.dumps({"scan_id": "scan-1", "findings": []}), encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "incomplete"):
                    docker_launcher._load_host_report("/app/reports/incomplete.json", "scan-1")
                valid = root / "valid.json"
                valid.write_text(json.dumps({"scan_id": "other", "findings": [], "inventory": {}}), encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "does not match"):
                    docker_launcher._load_host_report("/app/reports/valid.json", "scan-1")

    def test_report_path_symlink_cannot_escape_host_reports_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            root.mkdir()
            outside = Path(tmp) / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            link = root / "linked.json"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Symlink creation is unavailable on this platform: {exc}")
            with self.assertRaisesRegex(RuntimeError, "escapes"):
                docker_launcher.resolve_host_report_path("/app/reports/linked.json", root)

    @patch.object(docker_launcher, "_run_compose")
    @patch.object(docker_launcher, "inspect_lab_network")
    def test_builds_runs_and_confirms_persisted_container_result(self, inspect, run_compose):
        inspect.return_value = docker_launcher.LabNetwork(
            name="iot-security-lab",
            network_id="network-id",
            subnet="192.0.2.0/28",
            addresses=("192.0.2.2", "192.0.2.3"),
        )
        result_data = {
            "network": "iot-security-lab",
            "subnet": "192.0.2.0/28",
            "connected_addresses": ["192.0.2.2", "192.0.2.3"],
            "connections": [],
        }
        with patch.object(docker_launcher, "REPORTS_DIR", ROOT / "reports" / ".stage2-test") as report_dir:
            report_dir.mkdir(parents=True, exist_ok=True)

            def compose_side_effect(command, timeout):
                if "run" not in command:
                    return Mock(stdout="", stderr="", returncode=0)
                marker_arg = next(item for item in command if item.startswith("IOT_SCANNER_MARKER="))
                marker_name = marker_arg.split("=", 1)[1]
                (report_dir / marker_name).write_text(json.dumps(result_data), encoding="utf-8")
                return Mock(stdout=json.dumps(result_data) + "\n", stderr="", returncode=0)

            run_compose.side_effect = compose_side_effect
            try:
                result = docker_launcher.run_container_validation()
            finally:
                for path in report_dir.iterdir():
                    path.unlink()
                report_dir.rmdir()

        self.assertEqual(result, result_data)
        self.assertEqual(run_compose.call_count, 2)
        self.assertIn("build", run_compose.call_args_list[0].args[0])
        run_command = run_compose.call_args_list[1].args[0]
        self.assertIn("--rm", run_command)
        self.assertIn("--no-deps", run_command)
        self.assertTrue(any(item.startswith("IOT_LAB_DEVICE_ENDPOINTS=") for item in run_command))
        self.assertEqual(run_command[-1], "scanner")

    @patch.object(docker_launcher.subprocess, "run")
    def test_rejects_malformed_docker_json(self, run):
        run.return_value = Mock(returncode=0, stdout="not json", stderr="")
        with self.assertRaisesRegex(docker_launcher.DockerNetworkValidationError, "malformed"):
            docker_launcher.inspect_lab_network()


if __name__ == "__main__":
    unittest.main()
