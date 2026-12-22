import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import http_scanner


class TestHttpScanner(unittest.TestCase):
    def test_extract_exposed_info_collects_fields_and_open_endpoints(self):
        endpoints = [
            {
                "path": "/config",
                "unauthenticated_access": True,
                "server_header": "Werkzeug/3.0",
                "data": {
                    "device_id": "cam-01",
                    "firmware_version": "1.2.3",
                    "mqtt_broker": "127.0.0.1",
                    "mqtt_port": 1883,
                },
            },
            {
                "path": "/status",
                "unauthenticated_access": False,
                "server_header": "Werkzeug/3.0",
                "data": {"status": "ok"},
            },
        ]
        info = http_scanner.extract_exposed_info(endpoints)
        self.assertEqual(info["device_id"], "cam-01")
        self.assertEqual(info["firmware_version"], "1.2.3")
        self.assertEqual(info["mqtt_broker"], "127.0.0.1")
        self.assertEqual(info["mqtt_port"], 1883)
        self.assertEqual(info["server_versions"], ["Werkzeug/3.0"])
        self.assertEqual(info["open_endpoints"], ["/config"])

    def test_build_findings_flags_unauthenticated_config_and_missing_headers(self):
        endpoints = [
            {
                "path": "/config",
                "url": "http://127.0.0.1:8080/config",
                "reachable": True,
                "status_code": 200,
                "unauthenticated_access": True,
                "missing_security_headers": ["X-Content-Type-Options", "Cache-Control"],
            }
        ]
        findings = http_scanner.build_findings(endpoints)
        types = [f["type"] for f in findings]
        self.assertIn("unauthenticated_sensitive_endpoint", types)
        self.assertIn("missing_security_headers", types)
        sensitive = next(f for f in findings if f["type"] == "unauthenticated_sensitive_endpoint")
        self.assertIn("evidence", sensitive)
        self.assertIn("description", sensitive)

    def test_build_findings_detects_redirect_and_deduplicates(self):
        endpoints = [
            {
                "path": "/config",
                "url": "http://127.0.0.1:8080/config",
                "reachable": True,
                "status_code": 302,
                "auth_status": "redirect_to_login",
                "is_redirect": True,
                "redirect_location": "/login",
                "unauthenticated_access": False,
                "missing_security_headers": ["X-Content-Type-Options"],
            },
            {
                "path": "/config",
                "url": "http://127.0.0.1:8080/config",
                "reachable": True,
                "status_code": 302,
                "auth_status": "redirect_to_login",
                "is_redirect": True,
                "redirect_location": "/login",
                "unauthenticated_access": False,
                "missing_security_headers": ["X-Content-Type-Options"],
            },
        ]
        findings = http_scanner.build_findings(endpoints)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "http_redirect_detected")
        self.assertEqual(findings[0]["evidence"]["auth_status"], "redirect_to_login")

    def test_auth_required_401_is_not_flagged_as_open(self):
        endpoints = [
            {
                "path": "/config",
                "url": "http://127.0.0.1:8080/config",
                "reachable": True,
                "status_code": 401,
                "auth_status": "authentication_required",
                "is_redirect": False,
                "unauthenticated_access": False,
                "missing_security_headers": [],
            }
        ]
        findings = http_scanner.build_findings(endpoints)
        self.assertEqual(findings, [])
        exposed = http_scanner.extract_exposed_info(endpoints)
        fp = http_scanner.build_fingerprint_evidence("http://127.0.0.1:8080", endpoints, exposed)
        self.assertTrue(fp["auth_required"])

    def test_scan_all_devices_handles_unreachable_target_gracefully(self):
        targets = [
            {
                "name": "Offline Device",
                "base_url": "http://127.0.0.1:59999",
                "endpoints": ["/status"],
            }
        ]
        results = http_scanner.scan_all_devices(targets=targets, timeout=0.5)
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["reachable"])
        self.assertIsNone(results[0]["fingerprint_evidence"]["auth_required"])


    def test_unknown_device_classification_when_server_header_missing(self):
        endpoints = [
            {
                "path": "/status",
                "url": "http://127.0.0.1:8085/status",
                "reachable": True,
                "status_code": 200,
                "auth_status": "unauthenticated_open",
                "is_redirect": False,
                "unauthenticated_access": True,
                "server_header": None,
                "missing_security_headers": [],
            }
        ]
        exposed = http_scanner.extract_exposed_info(endpoints)
        fp = http_scanner.build_fingerprint_evidence("http://127.0.0.1:8085", endpoints, exposed)
        self.assertEqual(fp["classification"], "unknown")
        self.assertEqual(fp["match_confidence"], "none")


    def test_dynamic_targets_preserve_expected_schema(self):
        dynamic_targets = [
            {
                "name": "Smart Plug Lab",
                "base_url": "http://127.0.0.1:59998",
                "endpoints": ["/status", "/config"],
            },
            {
                "name": "Door Lock Lab",
                "base_url": "http://127.0.0.1:59997",
                "endpoints": ["/status"],
            },
        ]
        results = http_scanner.scan_all_devices(targets=dynamic_targets, timeout=0.3)
        self.assertEqual(len(results), 2)
        expected_keys = {
            "target_name",
            "base_url",
            "scanned_at",
            "reachable",
            "exposed_info",
            "fingerprint_evidence",
            "findings",
            "endpoints",
        }
        for item in results:
            self.assertTrue(expected_keys.issubset(item.keys()))


    def test_deduplication_and_no_false_positive_on_redirect_or_401(self):
        endpoints = [
            {
                "path": "/login",
                "url": "http://127.0.0.1:8085/login",
                "reachable": True,
                "status_code": 302,
                "auth_status": "redirect",
                "is_redirect": True,
                "redirect_location": "/auth",
                "unauthenticated_access": False,
                "server_header": "Werkzeug/3.0",
                "missing_security_headers": ["X-Content-Type-Options"],
            },
            {
                "path": "/admin",
                "url": "http://127.0.0.1:8085/admin",
                "reachable": True,
                "status_code": 401,
                "auth_status": "authentication_required",
                "is_redirect": False,
                "unauthenticated_access": False,
                "server_header": "Werkzeug/3.0",
                "missing_security_headers": ["X-Content-Type-Options"],
            },
            {
                "path": "/admin-copy",
                "url": "http://127.0.0.1:8085/admin-copy",
                "reachable": True,
                "status_code": 403,
                "auth_status": "authentication_required",
                "is_redirect": False,
                "unauthenticated_access": False,
                "server_header": "Werkzeug/3.0",
                "missing_security_headers": ["X-Content-Type-Options"],
            },
        ]
        exposed = http_scanner.extract_exposed_info(endpoints)
        exposed_with_dicts = dict(exposed)
        exposed_with_dicts["open_endpoints"] = [
            {"path": ep["path"], "status_code": ep["status_code"]}
            for ep in endpoints
            if ep.get("unauthenticated_access")
        ]
        target_report = {
            "target_name": "Lab HTTP",
            "base_url": "http://127.0.0.1:8085",
            "reachable": True,
            "endpoints": endpoints,
            "exposed_info": exposed_with_dicts,
        }
        findings = http_scanner.build_findings(target_report)
        titles = [f["title"] for f in findings]
        self.assertNotIn("Unauthenticated HTTP Access", titles)
        header_findings = [f for f in findings if "Header" in f["title"] or "header" in f["title"].lower()]
        self.assertLessEqual(len(header_findings), 1)
        for f in findings:
            self.assertIn("evidence", f)
            self.assertNotEqual(f["evidence"], f.get("description"))


if __name__ == "__main__":
    unittest.main()
