import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import baseline_checker, report_generator
from scanner.http_scanner import SECURITY_HEADERS


def _endpoint(path, status=200, reachable=True, unauthenticated=False, missing=None):
    missing = list(missing or [])
    present = {header: "set" for header in SECURITY_HEADERS if header not in missing}
    return {
        "path": path,
        "reachable": reachable,
        "status_code": status if reachable else None,
        "unauthenticated_access": unauthenticated,
        "present_security_headers": present,
        "missing_security_headers": missing,
    }


def _secure_http_results():
    return [
        {
            "target_name": "IoT Camera",
            "endpoints": [
                _endpoint("/config", status=401),
                _endpoint("/snapshot", status=403),
                _endpoint("/status", status=200),
            ],
        },
        {
            "target_name": "IoT Gateway",
            "endpoints": [
                _endpoint("/config", status=401),
                _endpoint("/devices", status=403),
                _endpoint("/status", status=200),
            ],
        },
    ]


def _secure_mqtt_results():
    return {
        "reachable": True,
        "checks": {
            "anonymous_connection": {"allowed": False, "reason_code": "Not authorized", "error": None},
            "tls_port": {"port": 8883, "open": True, "tls_confirmed": True},
        },
    }


class TestBaselineChecker(unittest.TestCase):
    def _check(self, baseline, check_id):
        return next(check for check in baseline["checks"] if check["check_id"] == check_id)

    def test_mqtt_anonymous_access_detected(self):
        mqtt = _secure_mqtt_results()
        mqtt["checks"]["anonymous_connection"] = {"allowed": True, "reason_code": "Success"}
        result = self._check(baseline_checker.evaluate_baseline([], mqtt), "mqtt_anonymous_access")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["affected_device"], "MQTT Broker")

    def test_missing_tls_is_detected(self):
        mqtt = _secure_mqtt_results()
        mqtt["checks"]["tls_port"]["open"] = False
        result = self._check(baseline_checker.evaluate_baseline([], mqtt), "mqtt_tls")
        self.assertEqual(result["status"], "FAIL")

    def test_open_tcp_port_without_tls_confirmation_is_unknown(self):
        mqtt = _secure_mqtt_results()
        mqtt["checks"]["tls_port"].pop("tls_confirmed")
        result = self._check(baseline_checker.evaluate_baseline([], mqtt), "mqtt_tls")
        self.assertEqual(result["status"], "UNKNOWN")

    def test_unauthenticated_sensitive_http_endpoints_are_detected(self):
        http = _secure_http_results()
        http[0]["endpoints"][0] = _endpoint("/config", unauthenticated=True)
        baseline = baseline_checker.evaluate_baseline(http, _secure_mqtt_results())
        result = self._check(baseline, "http_auth_iot_camera_config")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["evidence"]["status_code"], 200)

    def test_missing_http_security_headers_are_detected(self):
        http = _secure_http_results()
        http[0]["endpoints"][0] = _endpoint("/config", status=401, missing=["Content-Security-Policy"])
        result = self._check(
            baseline_checker.evaluate_baseline(http, _secure_mqtt_results()),
            "http_security_headers_iot_camera",
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["evidence"]["missing"], [{"path": "/config", "header": "Content-Security-Policy"}])

    def test_secure_evidence_passes_checks(self):
        baseline = baseline_checker.evaluate_baseline(_secure_http_results(), _secure_mqtt_results())
        self.assertGreater(baseline["summary"]["PASS"], 0)
        self.assertEqual(baseline["summary"]["FAIL"], 0)
        self.assertEqual(baseline["summary"]["UNKNOWN"], 0)

    def test_missing_or_inconclusive_evidence_is_unknown(self):
        baseline = baseline_checker.evaluate_baseline()
        self.assertEqual(baseline["summary"]["FAIL"], 0)
        self.assertEqual(baseline["summary"]["PASS"], 0)
        self.assertGreater(baseline["summary"]["UNKNOWN"], 0)

        inconclusive = _endpoint("/config", status=404)
        inconclusive.update({"present_security_headers": {}, "missing_security_headers": None})
        http = [{"target_name": "IoT Camera", "endpoints": [inconclusive]}]
        auth = self._check(baseline_checker.evaluate_baseline(http, {}), "http_auth_iot_camera_config")
        headers = self._check(baseline_checker.evaluate_baseline(http, {}), "http_security_headers_iot_camera")
        self.assertEqual(auth["status"], "UNKNOWN")
        self.assertEqual(headers["status"], "UNKNOWN")

        http_error = _endpoint("/config", status=401)
        http_error.update({"error": "HTTP 401", "present_security_headers": {},
                           "missing_security_headers": list(SECURITY_HEADERS)})
        error_results = [{"target_name": "IoT Camera", "endpoints": [http_error]}]
        error_baseline = baseline_checker.evaluate_baseline(error_results, {})
        self.assertEqual(self._check(error_baseline, "http_auth_iot_camera_config")["status"], "PASS")
        self.assertEqual(self._check(error_baseline, "http_security_headers_iot_camera")["status"], "UNKNOWN")

    def test_checks_have_required_fields(self):
        baseline = baseline_checker.evaluate_baseline()
        for check in baseline["checks"]:
            for field in (
                "check_id", "category", "description", "status",
                "affected_device", "evidence", "recommendation",
            ):
                self.assertIn(field, check)
            self.assertIn(check["status"], ("PASS", "FAIL", "UNKNOWN"))

    def test_baseline_integrates_as_separate_report_section(self):
        baseline = baseline_checker.evaluate_baseline(_secure_http_results(), _secure_mqtt_results())
        report = report_generator.generate_report(
            "IoT Lab", [], inventory={"devices": []}, evidence={"http": [], "mqtt": {}},
            baseline=baseline,
        )
        self.assertEqual(report["baseline"], baseline)
        self.assertIn("findings", report)
        self.assertIn("summary", report)


if __name__ == "__main__":
    unittest.main()
