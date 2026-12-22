import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import cve_mapper

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def _match(criteria, **bounds):
    return {"vulnerable": True, "criteria": criteria, **bounds}


def _record(cve_id, matches, operator=None, score=7.5, severity="HIGH", metric="cvssMetricV31"):
    configuration = {"nodes": [{"operator": "OR", "cpeMatch": matches}]}
    if operator:
        configuration["operator"] = operator
    return {"cve": {
        "id": cve_id,
        "published": "2099-01-01T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"Test description for {cve_id}."}],
        "metrics": {metric: [{"type": "Primary",
                              "cvssData": {"baseScore": score, "baseSeverity": severity}}]},
        "configurations": [configuration],
        "references": [{"url": f"https://example.test/{cve_id}"}],
    }}


MOSQUITTO = "cpe:2.3:a:eclipse:mosquitto:"
MOSQUITTO_RECORDS = [
    # Affects every version before 2.0.19: 2.0.18 is inside the range.
    _record("CVE-2099-0001", [_match(MOSQUITTO + "*:*:*:*:*:*:*:*", versionEndExcluding="2.0.19")]),
    # Fixed long ago: 2.0.18 is outside the range.
    _record("CVE-2099-0002", [_match(MOSQUITTO + "*:*:*:*:*:*:*:*",
                                     versionStartIncluding="1.5", versionEndExcluding="2.0.10")], score=9.8,
            severity="CRITICAL"),
    # Lists exactly 2.0.18.
    _record("CVE-2099-0003", [_match(MOSQUITTO + "2.0.18:*:*:*:*:*:*:*")], score=5.3, severity="MEDIUM"),
    # A different product must never match.
    _record("CVE-2099-0004", [_match("cpe:2.3:a:other:mosquitto_plugin:*:*:*:*:*:*:*:*",
                                     versionEndExcluding="9.0")]),
    # Vulnerable only on a specific platform ("AND"): potential, not confirmed.
    _record("CVE-2099-0005", [_match(MOSQUITTO + "*:*:*:*:*:*:*:*", versionEndIncluding="2.0.18")],
            operator="AND"),
]


def _evidence(sys_version="mosquitto version 2.0.18"):
    return {
        "network": {
            "target": "172.30.0.0/24",
            "open_ports": [
                {"target": "172.30.0.2", "port": 1883, "protocol": "tcp",
                 "service": {"name": "mqtt", "product": "Mosquitto", "version": "2.0.18", "extrainfo": None}},
                {"target": "172.30.0.3", "port": 8080, "protocol": "tcp",
                 "service": {"name": "http", "product": "SimpleHTTPServer", "version": "0.6",
                             "extrainfo": "Python 3.12.8"}},
                {"target": "172.30.0.4", "port": 8081, "protocol": "tcp",
                 "service": {"name": "http", "product": "IoTGateway", "version": "1.0.0", "extrainfo": None}},
            ],
        },
        "mqtt": {"host": "172.30.0.2", "port": 1883, "reachable": True,
                 "checks": {"sys_topic": {"allowed": True, "sample_message": {
                     "topic": "$SYS/broker/version", "payload": sys_version}}}},
    }


def _client(tmp, fetch, **kwargs):
    return cve_mapper.NvdClient(cache_dir=tmp, api_key="", fetch=fetch, sleep=Mock(),
                                now=lambda: NOW, **kwargs)


def _pages(records_by_product):
    def fetch(url, headers, timeout):
        decoded = urllib.parse.unquote(url)
        for marker, records in records_by_product.items():
            if marker in decoded:
                return {"resultsPerPage": len(records), "startIndex": 0,
                        "totalResults": len(records), "vulnerabilities": records}
        return {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    return Mock(side_effect=fetch)


class TestCollectSoftware(unittest.TestCase):
    def test_collects_nmap_products_python_runtime_and_mqtt_sys_version(self):
        observations = cve_mapper.collect_software(_evidence())
        found = {(o["product"], o["version"], o["source"]) for o in observations}
        self.assertIn(("mosquitto", "2.0.18", "Nmap service detection"), found)
        self.assertIn(("mosquitto", "2.0.18", "MQTT $SYS/broker/version"), found)
        self.assertIn(("python", "3.12.8", "Nmap service detection (extra info)"), found)
        gateway = [o for o in observations if o["raw_product"] == "IoTGateway"][0]
        self.assertIsNone(gateway["vendor"], "Synthetic products must not be normalised to a vendor")

    def test_same_product_and_version_is_merged_once(self):
        grouped = cve_mapper.group_software(cve_mapper.collect_software(_evidence()))
        mosquitto = [g for g in grouped if g["product"] == "mosquitto"]
        self.assertEqual(len(mosquitto), 1)
        self.assertEqual(len(mosquitto[0]["observed_on"]), 2)


class TestVersionMatching(unittest.TestCase):
    def test_version_ranges_are_respected(self):
        cves = {c["cve_id"]: c for c in cve_mapper.match_cves(MOSQUITTO_RECORDS, "eclipse", "mosquitto", "2.0.18")}
        self.assertEqual(cves["CVE-2099-0001"]["match"], cve_mapper.CONFIRMED)
        self.assertNotIn("CVE-2099-0002", cves, "A version outside the range must not match")
        self.assertEqual(cves["CVE-2099-0003"]["match"], cve_mapper.CONFIRMED)
        self.assertNotIn("CVE-2099-0004", cves, "Another product's CVE must not match")
        self.assertEqual(cves["CVE-2099-0005"]["match"], cve_mapper.POTENTIAL)

    def test_fix_listed_for_another_release_series_is_only_potential(self):
        python = "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*"
        for bounds in ({"versionEndExcluding": "3.13.13"},
                       {"versionStartIncluding": "3.12.0", "versionEndIncluding": "3.14.4"}):
            record = [_record("CVE-2099-0020", [_match(python, **bounds)])]
            result = cve_mapper.match_cves(record, "python", "python", "3.12.16")
            self.assertEqual(result[0]["match"], cve_mapper.POTENTIAL)
        same = [_record("CVE-2099-0021", [_match(python, versionEndExcluding="3.12.20")])]
        self.assertEqual(cve_mapper.match_cves(same, "python", "python", "3.12.16")[0]["match"],
                         cve_mapper.CONFIRMED)

    def test_patched_version_gets_no_cves(self):
        self.assertEqual(cve_mapper.match_cves(MOSQUITTO_RECORDS[:4], "eclipse", "mosquitto", "2.0.20"), [])

    def test_trailing_zero_versions_compare_equal(self):
        record = [_record("CVE-2099-0010", [_match(MOSQUITTO + "2.0:*:*:*:*:*:*:*")])]
        self.assertEqual(cve_mapper.match_cves(record, "eclipse", "mosquitto", "2.0.0")[0]["match"],
                         cve_mapper.CONFIRMED)

    def test_unbounded_all_versions_is_only_potential(self):
        record = [_record("CVE-2099-0011", [_match(MOSQUITTO + "*:*:*:*:*:*:*:*")])]
        self.assertEqual(cve_mapper.match_cves(record, "eclipse", "mosquitto", "2.0.18")[0]["match"],
                         cve_mapper.POTENTIAL)

    def test_non_vulnerable_criteria_is_ignored(self):
        record = [_record("CVE-2099-0012", [{"vulnerable": False,
                                             "criteria": MOSQUITTO + "2.0.18:*:*:*:*:*:*:*"}])]
        self.assertEqual(cve_mapper.match_cves(record, "eclipse", "mosquitto", "2.0.18"), [])

    def test_duplicate_cve_across_configurations_is_listed_once(self):
        record = _record("CVE-2099-0013", [_match(MOSQUITTO + "2.0.18:*:*:*:*:*:*:*")])
        record["cve"]["configurations"].append(
            {"nodes": [{"cpeMatch": [_match(MOSQUITTO + "*:*:*:*:*:*:*:*", versionEndExcluding="3.0")]}]})
        result = cve_mapper.match_cves([record, record], "eclipse", "mosquitto", "2.0.18")
        self.assertEqual([c["cve_id"] for c in result], ["CVE-2099-0013"])

    def test_newest_cvss_version_is_preferred(self):
        record = _record("CVE-2099-0014", [_match(MOSQUITTO + "2.0.18:*:*:*:*:*:*:*")])
        record["cve"]["metrics"]["cvssMetricV2"] = [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]
        cve = cve_mapper.match_cves([record], "eclipse", "mosquitto", "2.0.18")[0]
        self.assertEqual((cve["cvss_version"], cve["cvss_score"], cve["severity"]), ("3.1", 7.5, "HIGH"))


class TestBuildMapping(unittest.TestCase):
    def test_full_mapping_classifies_each_software_item(self):
        with tempfile.TemporaryDirectory() as tmp:
            fetch = _pages({"eclipse:mosquitto": MOSQUITTO_RECORDS})
            mapping = cve_mapper.build_cve_mapping(_evidence(), _client(tmp, fetch))
        by_product = {item["raw_product"]: item for item in mapping["software"]}
        self.assertEqual(by_product["Mosquitto"]["status"], cve_mapper.CONFIRMED)
        self.assertEqual(by_product["IoTGateway"]["status"], cve_mapper.NO_MATCH)
        self.assertEqual(by_product["IoTGateway"]["cves"], [])
        self.assertEqual(by_product["Python"]["status"], cve_mapper.NO_MATCH)
        self.assertEqual(mapping["status"], "completed")
        self.assertEqual(mapping["summary"]["confirmed_cves"], 2)
        self.assertEqual(mapping["summary"]["potential_cves"], 1)
        queried = urllib.parse.unquote(" ".join(call.args[0] for call in fetch.call_args_list))
        self.assertNotIn("IoTGateway", queried, "Synthetic products must never be sent to NVD")
        self.assertNotIn("simplehttpserver", queried.lower())

    def test_software_without_version_is_not_looked_up(self):
        evidence = _evidence()
        evidence["network"]["open_ports"][0]["service"]["version"] = None
        evidence["mqtt"]["checks"] = {}
        with tempfile.TemporaryDirectory() as tmp:
            fetch = _pages({})
            mapping = cve_mapper.build_cve_mapping(evidence, _client(tmp, fetch))
        mosquitto = [s for s in mapping["software"] if s["raw_product"] == "Mosquitto"][0]
        self.assertEqual(mosquitto["status"], cve_mapper.NO_MATCH)
        self.assertIn("No version", mosquitto["reason"])

    def test_empty_evidence_gives_empty_completed_mapping(self):
        mapping = cve_mapper.build_cve_mapping({}, _client("unused", _pages({})))
        self.assertEqual((mapping["status"], mapping["software"]), ("completed", []))


class TestNvdClient(unittest.TestCase):
    def test_pages_are_followed_until_total_results(self):
        pages = [
            {"resultsPerPage": 1, "startIndex": 0, "totalResults": 2, "vulnerabilities": MOSQUITTO_RECORDS[:1]},
            {"resultsPerPage": 1, "startIndex": 1, "totalResults": 2, "vulnerabilities": MOSQUITTO_RECORDS[1:2]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            fetch = Mock(side_effect=pages)
            records, origin = _client(tmp, fetch).product_cves("eclipse", "mosquitto")
        self.assertEqual((len(records), origin, fetch.call_count), (2, "NVD", 2))
        self.assertIn("startIndex=1", fetch.call_args_list[1].args[0])

    def test_rate_limit_response_is_retried(self):
        error = urllib.error.HTTPError("url", 429, "Too Many Requests", {}, None)
        page = {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": MOSQUITTO_RECORDS[:1]}
        with tempfile.TemporaryDirectory() as tmp:
            client = _client(tmp, Mock(side_effect=[error, page]))
            records, _ = client.product_cves("eclipse", "mosquitto")
        self.assertEqual(len(records), 1)
        client.sleep.assert_called()

    def test_api_key_is_sent_in_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            fetch = _pages({})
            client = cve_mapper.NvdClient(cache_dir=tmp, api_key="test-key", fetch=fetch,
                                          sleep=Mock(), now=lambda: NOW)
            client.product_cves("eclipse", "mosquitto")
        self.assertEqual(fetch.call_args.args[1]["apiKey"], "test-key")
        self.assertEqual(client.delay, cve_mapper.DELAY_WITH_KEY)

    def test_fresh_cache_avoids_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            _client(tmp, _pages({"eclipse:mosquitto": MOSQUITTO_RECORDS})).product_cves("eclipse", "mosquitto")
            fetch = Mock(side_effect=AssertionError("network must not be used"))
            records, origin = _client(tmp, fetch).product_cves("eclipse", "mosquitto")
        self.assertEqual((len(records), origin), (len(MOSQUITTO_RECORDS), "cache"))

    def test_unreachable_nvd_falls_back_to_stale_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = cve_mapper.NvdClient(cache_dir=tmp, api_key="", fetch=_pages({"eclipse:mosquitto": MOSQUITTO_RECORDS}),
                                       sleep=Mock(), now=lambda: NOW - timedelta(days=3))
            old.product_cves("eclipse", "mosquitto")
            offline = _client(tmp, Mock(side_effect=urllib.error.URLError("no route")))
            records, origin = offline.product_cves("eclipse", "mosquitto")
        self.assertEqual(len(records), len(MOSQUITTO_RECORDS))
        self.assertIn("stale cache", origin)

    def test_unreachable_nvd_without_cache_is_not_checked_and_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            fetch = Mock(side_effect=urllib.error.URLError("no route"))
            client = _client(tmp, fetch)
            mapping = cve_mapper.build_cve_mapping(_evidence(), client)
        mosquitto = [s for s in mapping["software"] if s["raw_product"] == "Mosquitto"][0]
        self.assertEqual(mosquitto["status"], cve_mapper.NOT_CHECKED)
        self.assertEqual(mapping["status"], cve_mapper.NOT_CHECKED)
        self.assertEqual(fetch.call_count, 2, "One attempt per product, no retries when offline")

    def test_offline_mode_and_switch_do_not_touch_network(self):
        fetch = Mock(side_effect=AssertionError("network must not be used"))
        with tempfile.TemporaryDirectory() as tmp:
            mapping = cve_mapper.build_cve_mapping(_evidence(), _client(tmp, fetch, allow_network=False))
            self.assertEqual(mapping["status"], cve_mapper.NOT_CHECKED)
            with patch.dict(os.environ, {"IOT_CVE_LOOKUP": "off"}):
                self.assertFalse(_client(tmp, fetch).allow_network)


class TestReportIntegration(unittest.TestCase):
    def _report(self):
        return {
            "scan_id": "scan-cve-1",
            "evidence": _evidence(),
            "scan_metadata": {"http": [{"device": "IoT Camera", "base_url": "http://172.30.0.3:8080"}]},
            "summary": {"High": 1, "Medium": 0, "Low": 0, "total": 1},
            "findings": [
                {"finding_id": "finding-a", "type": "mqtt_sys_info_disclosure", "target": "172.30.0.2:1883",
                 "severity": "Low"},
                {"finding_id": "finding-b", "type": "missing_security_headers", "target": "IoT Camera",
                 "severity": "Low"},
            ],
        }

    def test_enrich_adds_mapping_and_references_without_changing_findings(self):
        report = self._report()
        with tempfile.TemporaryDirectory() as tmp:
            cve_mapper.enrich_report(report, _client(tmp, _pages({"eclipse:mosquitto": MOSQUITTO_RECORDS})))
        self.assertIn("cve_mapping", report)
        refs = report["findings"][0]["cve_references"][0]
        self.assertEqual(refs["status"], cve_mapper.CONFIRMED)
        self.assertIn("CVE-2099-0001", refs["cve_ids"])
        self.assertNotIn("cve_references", report["findings"][1], "Python had no CVEs in this test")
        self.assertEqual(report["summary"], {"High": 1, "Medium": 0, "Low": 0, "total": 1})
        self.assertEqual([f["severity"] for f in report["findings"]], ["Low", "Low"])

    def test_enrich_saved_report_updates_report_and_history_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = self._report()
            report["cve_mapping"] = {"status": "not_checked", "software": []}
            (tmp / "history").mkdir()
            report_path = tmp / "report.json"
            history = dict(report, change_detection={"findings": {"new": []}})
            report_path.write_text(json.dumps(report), encoding="utf-8")
            (tmp / "history" / "scan-cve-1.json").write_text(json.dumps(history), encoding="utf-8")
            client = _client(tmp / "cache", _pages({"eclipse:mosquitto": MOSQUITTO_RECORDS}))
            cve_mapper.enrich_saved_report(report_path, history_dir=tmp / "history", client=client)
            saved = json.loads(report_path.read_text(encoding="utf-8"))
            saved_history = json.loads((tmp / "history" / "scan-cve-1.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["cve_mapping"]["status"], "completed")
        self.assertEqual(saved_history["cve_mapping"], saved["cve_mapping"])
        self.assertEqual(saved_history["change_detection"], {"findings": {"new": []}})
        self.assertIn("cve_references", saved_history["findings"][0])

    def test_rejects_file_without_scan_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                cve_mapper.enrich_saved_report(path, client=_client(tmp, _pages({})))


if __name__ == "__main__":
    unittest.main()
