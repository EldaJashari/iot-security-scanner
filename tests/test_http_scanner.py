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
                'path': '/config',
                'unauthenticated_access': True,
                'server_header': 'Werkzeug/3.0',
                'data': {
                    'device_id': 'cam-01',
                    'firmware_version': '1.2.3',
                    'mqtt_broker': '127.0.0.1',
                    'mqtt_port': 1883,
                },
            },
            {
                'path': '/status',
                'unauthenticated_access': False,
                'server_header': 'Werkzeug/3.0',
                'data': {'status': 'ok'},
            },
        ]
        info = http_scanner.extract_exposed_info(endpoints)
        self.assertEqual(info['device_id'], 'cam-01')
        self.assertEqual(info['firmware_version'], '1.2.3')
        self.assertEqual(info['mqtt_broker'], '127.0.0.1')
        self.assertEqual(info['mqtt_port'], 1883)
        self.assertEqual(info['server_versions'], ['Werkzeug/3.0'])
        self.assertEqual(info['open_endpoints'], ['/config'])

    def test_build_findings_flags_unauthenticated_config_and_missing_headers(self):
        endpoints = [
            {
                'path': '/config',
                'reachable': True,
                'unauthenticated_access': True,
                'missing_security_headers': ['X-Content-Type-Options', 'Cache-Control'],
            }
        ]
        findings = http_scanner.build_findings(endpoints)
        types = [f['type'] for f in findings]
        self.assertIn('unauthenticated_sensitive_endpoint', types)
        self.assertIn('missing_security_headers', types)

    def test_http_404_does_not_report_missing_security_headers_for_missing_endpoint(self):
        findings = http_scanner.build_findings([{
            "path": "/missing", "reachable": True, "status_code": 404,
            "unauthenticated_access": False,
            "missing_security_headers": http_scanner.SECURITY_HEADERS.copy(),
        }])
        self.assertEqual(findings, [])

    def test_scan_all_devices_handles_unreachable_target_gracefully(self):
        targets = [
            {
                'name': 'Offline Device',
                'base_url': 'http://127.0.0.1:59999',
                'endpoints': ['/status'],
            }
        ]
        results = http_scanner.scan_all_devices(targets=targets, timeout=0.5)
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]['reachable'])


if __name__ == '__main__':
    unittest.main()
