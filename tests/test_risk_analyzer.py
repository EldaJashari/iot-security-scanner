import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import risk_analyzer


class TestRiskAnalyzer(unittest.TestCase):
    def test_confirmed_anonymous_publish_is_high(self):
        f = risk_analyzer.classify_finding({"type": "mqtt_anonymous_publish", "confirmed": True})
        self.assertEqual(f["severity"], "High")
        self.assertIn("ACL", f["recommendation"])

    def test_unconfirmed_evidence_lowers_severity(self):
        f = risk_analyzer.classify_finding({"type": "mqtt_anonymous_publish", "confirmed": False})
        self.assertEqual(f["severity"], "Medium")

    def test_exposed_data_raises_subscribe_severity(self):
        plain = risk_analyzer.classify_finding({"type": "mqtt_anonymous_subscribe", "confirmed": True})
        exposed = risk_analyzer.classify_finding(
            {"type": "mqtt_anonymous_subscribe", "confirmed": True, "data_exposed": True}
        )
        self.assertEqual(plain["severity"], "Medium")
        self.assertEqual(exposed["severity"], "High")

    def test_sys_info_disclosure_is_low(self):
        f = risk_analyzer.classify_finding({"type": "mqtt_sys_info_disclosure"})
        self.assertEqual(f["severity"], "Low")

    def test_http_findings_are_classified_too(self):
        config = risk_analyzer.classify_finding(
            {"type": "unauthenticated_sensitive_endpoint", "endpoint": "/config"}
        )
        snapshot = risk_analyzer.classify_finding(
            {"type": "unauthenticated_sensitive_endpoint", "endpoint": "/snapshot"}
        )
        headers = risk_analyzer.classify_finding({"type": "missing_security_headers"})
        self.assertEqual(config["severity"], "High")
        self.assertEqual(snapshot["severity"], "Medium")
        self.assertEqual(headers["severity"], "Low")

    def test_unknown_type_gets_default_rule(self):
        f = risk_analyzer.classify_finding({"type": "something_new"})
        self.assertEqual(f["severity"], "Low")
        self.assertEqual(f["recommendation"], "Review the finding manually.")

    def test_analyze_sorts_high_first_and_summarize_counts(self):
        findings = [
            {"type": "mqtt_sys_info_disclosure"},
            {"type": "mqtt_anonymous_publish", "confirmed": True},
            {"type": "mqtt_anonymous_connection"},
        ]
        result = risk_analyzer.analyze_findings(findings)
        self.assertEqual([f["severity"] for f in result], ["High", "Medium", "Low"])
        self.assertEqual(
            risk_analyzer.summarize(result),
            {"High": 1, "Medium": 1, "Low": 1, "total": 3},
        )


if __name__ == "__main__":
    unittest.main()
