import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.motion_detector import motion_detector as module


class MotionDetectorTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.detector = module.MotionDetector(self.client)

    def test_identity_and_consistent_boolean_telemetry(self):
        for motion in (True, False):
            self.detector.rng = Mock()
            self.detector.rng.choice.return_value = motion
            self.detector.publish()
            topic, raw = self.client.publish.call_args.args[:2]
            value = json.loads(raw)
            self.assertEqual(topic, module.TOPIC)
            self.assertEqual(value["device_id"], "motion-detector-01")
            self.assertEqual(value["device_type"], "motion_detector")
            self.assertIs(type(value["motion_detected"]), bool)
            self.assertEqual(value["motion_detected"], motion)
            self.assertEqual(value["occupancy"], "occupied" if motion else "unoccupied")
            self.assertEqual(value["event"], "presence_detected" if motion else "area_clear")
            timestamp = datetime.fromisoformat(value["timestamp"])
            self.assertEqual(timestamp.tzinfo, timezone.utc)
            self.assertNotIn("command", value)

    def test_publish_failure_is_handled_safely(self):
        self.client.publish.side_effect = OSError("broker unavailable")
        self.detector.rng = Mock()
        self.detector.rng.choice.return_value = False
        self.detector.publish()  # Must not propagate the MQTT failure.
        self.client.publish.assert_called_once()


if __name__ == "__main__":
    unittest.main()
