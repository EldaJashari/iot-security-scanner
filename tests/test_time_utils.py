import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import time_utils


class TestTimeUtils(unittest.TestCase):
    def test_winter_timestamp_uses_cet(self):
        self.assertEqual(
            time_utils.format_local_timestamp("2026-01-15T12:00:00+00:00"),
            "2026-01-15 13:00 CET",
        )

    def test_summer_timestamp_uses_cest(self):
        self.assertEqual(
            time_utils.format_local_timestamp("2026-07-15T12:00:00Z"),
            "2026-07-15 14:00 CEST",
        )

    def test_legacy_naive_timestamp_is_interpreted_as_utc(self):
        parsed = time_utils.parse_timestamp("2026-01-15T12:00:00")
        self.assertEqual(parsed, datetime(2026, 1, 15, 12, tzinfo=timezone.utc))
        self.assertEqual(time_utils.format_local_timestamp("2026-01-15T12:00:00"), "2026-01-15 13:00 CET")

    def test_timestamp_sorting_uses_instant_not_string_offset(self):
        values = ["2026-01-01T02:00:00+02:00", "2026-01-01T01:00:00Z"]
        ordered = sorted(values, key=time_utils.timestamp_sort_key)
        self.assertEqual(ordered, [values[0], values[1]])

    def test_invalid_timestamp_sorts_before_valid_timestamp(self):
        values = ["invalid", "2026-01-01T00:00:00Z"]
        self.assertEqual(sorted(values, key=time_utils.timestamp_sort_key), values)


if __name__ == "__main__":
    unittest.main()
