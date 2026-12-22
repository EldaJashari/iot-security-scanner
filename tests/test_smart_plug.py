import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.smart_plug import smart_plug as module


class SmartPlugTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.device = module.SmartPlug(self.client)
        self.message = Mock()

    def command(self, **data):
        self.message.payload = json.dumps(data).encode()
        self.device.command(None, None, self.message)

    def test_starts_off(self):
        self.assertEqual(module.SmartPlug(Mock()).state, "off")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "secret")
    def test_valid_on_and_off_commands_in_secure_mode(self):
        for command in ("on", "off"):
            with self.subTest(command=command):
                self.command(device_id=module.DEVICE_ID, command=command, token="secret")
                self.assertEqual(self.device.state, command)

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "secret")
    def test_missing_and_wrong_tokens_are_rejected(self):
        for data in ({"device_id": module.DEVICE_ID, "command": "on"},
                     {"device_id": module.DEVICE_ID, "command": "on", "token": "wrong"}):
            self.command(**data)
            self.assertEqual(self.device.state, "off")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "")
    def test_empty_configured_token_fails_closed(self):
        self.command(device_id=module.DEVICE_ID, command="on", token="")
        self.assertEqual(self.device.state, "off")

    def test_invalid_json_and_command_do_not_change_state(self):
        self.message.payload = b"not json"
        self.device.command(None, None, self.message)
        self.command(device_id=module.DEVICE_ID, command="toggle", token="secret")
        self.assertEqual(self.device.state, "off")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "secret")
    def test_other_device_command_is_ignored(self):
        self.command(device_id="other", command="on", token="secret")
        self.assertEqual(self.device.state, "off")

    @patch.object(module, "INSECURE", True)
    @patch.object(module, "EXPECTED_TOKEN", None)
    def test_insecure_mode_must_be_explicit_and_still_validates_command(self):
        self.command(device_id=module.DEVICE_ID, command="on")
        self.assertEqual(self.device.state, "on")
        self.command(device_id=module.DEVICE_ID, command="bad")
        self.assertEqual(self.device.state, "on")

    def test_telemetry_power_matches_state_and_no_command_is_published(self):
        for state, power in (("off", 0.0), ("on", 42.0)):
            self.device.state = state
            self.device.publish()
            topic, raw = self.client.publish.call_args.args[:2]
            value = json.loads(raw)
            self.assertEqual(topic, module.TOPIC)
            self.assertEqual((value["device_id"], value["device_type"], value["state"], value["power_w"]),
                             (module.DEVICE_ID, module.DEVICE_TYPE, state, power))
            self.assertEqual(datetime.fromisoformat(value["timestamp"]).tzinfo, timezone.utc)
            self.assertNotIn("command", value)
        self.assertEqual(self.client.publish.call_count, 2)


if __name__ == "__main__":
    unittest.main()
