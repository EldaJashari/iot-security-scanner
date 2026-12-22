import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.door_lock import smart_door_lock as module


class SmartDoorLockTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.device = module.DoorLock(self.client)
        self.device.state = "locked"
        self.message = Mock()
        self.message.payload = b""

    def command(self, **data):
        self.message.payload = json.dumps(data).encode()
        self.device.command(None, None, self.message)

    def test_starts_locked(self):
        self.assertEqual(module.DoorLock(Mock()).state, "locked")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "secret")
    def test_valid_lock_and_unlock_commands_in_secure_mode(self):
        for command in ("unlock", "lock"):
            with self.subTest(command=command):
                self.command(device_id=module.DEVICE_ID, command=command, token="secret")
                self.assertEqual(self.device.state, "unlocked" if command == "unlock" else "locked")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "secret")
    def test_missing_and_wrong_tokens_are_rejected(self):
        for data in ({"device_id": module.DEVICE_ID, "command": "unlock"},
                     {"device_id": module.DEVICE_ID, "command": "unlock", "token": "wrong"}):
            with self.subTest(data=data):
                self.command(**data)
                self.assertEqual(self.device.state, "locked")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "")
    def test_empty_configured_token_fails_closed(self):
        self.command(device_id=module.DEVICE_ID, command="unlock", token="")
        self.assertEqual(self.device.state, "locked")

    def test_invalid_json_and_commands_do_not_change_state(self):
        self.message.payload = b"{bad"
        self.device.command(None, None, self.message)
        self.command(device_id=module.DEVICE_ID, command="open", token="secret")
        self.assertEqual(self.device.state, "locked")

    @patch.object(module, "INSECURE", False)
    @patch.object(module, "EXPECTED_TOKEN", "secret")
    def test_other_device_command_is_ignored(self):
        self.command(device_id="other", command="unlock", token="secret")
        self.assertEqual(self.device.state, "locked")

    @patch.object(module, "INSECURE", True)
    @patch.object(module, "EXPECTED_TOKEN", None)
    def test_insecure_mode_must_be_explicit_and_still_validates_command(self):
        self.command(device_id=module.DEVICE_ID, command="unlock")
        self.assertEqual(self.device.state, "unlocked")
        self.command(device_id=module.DEVICE_ID, command="bad")
        self.assertEqual(self.device.state, "unlocked")

    def test_telemetry_schema_timestamp_and_no_command_side_effect(self):
        self.device.publish()
        self.client.publish.assert_called_once()
        topic, raw = self.client.publish.call_args.args[:2]
        value = json.loads(raw)
        self.assertEqual(topic, module.TOPIC)
        self.assertEqual((value["device_id"], value["device_type"], value["state"]),
                         (module.DEVICE_ID, module.DEVICE_TYPE, "locked"))
        timestamp = datetime.fromisoformat(value["timestamp"])
        self.assertEqual(timestamp.tzinfo, timezone.utc)
        self.assertNotIn("command", value)


if __name__ == "__main__":
    unittest.main()
