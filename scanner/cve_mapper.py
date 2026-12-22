"""CVE mapping with the NIST National Vulnerability Database (NVD) CVE API 2.0.

This module turns the software versions that the scan already observed into
CVE information. It performs no scanning of its own:

1. Collect software from the report's evidence:
   - Nmap service detection (product, version and extra info such as the
     Python runtime of an HTTP service), and
   - the broker version the MQTT scanner read from ``$SYS/broker/version``.
2. Normalise each item to an NVD/CPE vendor and product. Only well-known,
   real products in ``KNOWN_PRODUCTS`` are looked up. Synthetic lab devices
   and invented firmware versions are never matched, so they can never receive
   unrelated CVEs.
3. Download the product's CVEs from NVD (cached on disk), then check the
   observed version against each CVE's affected version ranges locally.
4. Classify every result as ``confirmed``, ``potential``,
   ``no_reliable_match`` or ``not_checked``.

The result is stored in the report under ``cve_mapping``, and matching CVE IDs
are attached to related findings as ``cve_references``. The findings list, the
severity summary and scan-history change detection are left unchanged.

The lab network is internal (no internet), so a scan that runs inside the
scanner container records ``not_checked``. The host then completes the mapping
on the saved report (see ``enrich_saved_report``).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
SOURCE_NAME = "NIST NVD CVE API 2.0"
DEFAULT_CACHE_DIR = ROOT / ".cve_cache"
DEFAULT_HISTORY_DIR = ROOT / "reports" / "history"
CACHE_TTL = timedelta(hours=24)
RESULTS_PER_PAGE = 2000
REQUEST_TIMEOUT = 30
MAX_RETRIES = 3
# NVD allows 5 requests per 30 seconds without an API key and 50 with one.
DELAY_WITHOUT_KEY = 6.0
DELAY_WITH_KEY = 0.6
MAX_REFERENCES = 5

CONFIRMED = "confirmed"
POTENTIAL = "potential"
NO_MATCH = "no_reliable_match"
NOT_CHECKED = "not_checked"

# Real, widely deployed products the scanner can meet in the lab or on a host.
# Keys are lowercase product names as Nmap or a banner reports them.
KNOWN_PRODUCTS = {
    "mosquitto": ("eclipse", "mosquitto"),
    "eclipse mosquitto": ("eclipse", "mosquitto"),
    "python": ("python", "python"),
    "openssh": ("openbsd", "openssh"),
    "nginx": ("f5", "nginx"),
    "apache httpd": ("apache", "http_server"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "werkzeug": ("palletsprojects", "werkzeug"),
    "net-snmp": ("net-snmp", "net-snmp"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
}

_EXACT_VERSION = re.compile(r"^\d+(?:\.\d+){1,3}$")
_PYTHON_IN_TEXT = re.compile(r"\bPython[ /](\d+\.\d+(?:\.\d+)?)\b", re.IGNORECASE)
_MOSQUITTO_IN_TEXT = re.compile(r"\bmosquitto version (\d+(?:\.\d+)*)", re.IGNORECASE)


def lookup_enabled() -> bool:
    """CVE lookups can be switched off with IOT_CVE_LOOKUP=off (e.g. offline demos)."""
    return os.environ.get("IOT_CVE_LOOKUP", "on").strip().lower() not in ("0", "off", "false", "no")


class NvdLookupError(RuntimeError):
    """Raised when NVD data for a product cannot be obtained."""


# --------------------------------------------------------------------------
# 1. Collect and normalise observed software
# --------------------------------------------------------------------------

def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def normalize_version(raw) -> str | None:
    """Return a clean dotted version such as '2.0.18', or None."""
    if not isinstance(raw, str):
        return None
    match = re.search(r"\d+(?:\.\d+)*", raw)
    return match.group(0) if match else None


def normalize_product(raw) -> tuple[str, str] | None:
    """Map a reported product name to an NVD (vendor, product) pair."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    return KNOWN_PRODUCTS.get(" ".join(raw.lower().split()))


def _observation(vendor_product, raw_product, raw_version, host, port, source) -> dict:
    vendor, product = vendor_product if vendor_product else (None, None)
    return {
        "vendor": vendor,
        "product": product,
        "version": normalize_version(raw_version),
        "raw_product": raw_product,
        "raw_version": raw_version,
        "host": host,
        "port": port,
        "source": source,
    }


def collect_software(evidence: dict) -> list[dict]:
    """List software observations from network and MQTT scan evidence."""
    evidence = _dict(evidence)
    observations = []

    network = _dict(evidence.get("network"))
    for item in _list(network.get("open_ports")):
        if not isinstance(item, dict):
            continue
        service = _dict(item.get("service"))
        host = item.get("target") or network.get("target")
        port = item.get("port")
        product = service.get("product")
        version = service.get("version")
        if product:
            observations.append(_observation(
                normalize_product(product), product, version, host, port, "Nmap service detection",
            ))
        extrainfo = service.get("extrainfo")
        python = _PYTHON_IN_TEXT.search(extrainfo) if isinstance(extrainfo, str) else None
        if python:
            observations.append(_observation(
                KNOWN_PRODUCTS["python"], "Python", python.group(1), host, port,
                "Nmap service detection (extra info)",
            ))

    mqtt = _dict(evidence.get("mqtt"))
    sys_topic = _dict(_dict(mqtt.get("checks")).get("sys_topic"))
    payload = _dict(sys_topic.get("sample_message")).get("payload")
    mosquitto = _MOSQUITTO_IN_TEXT.search(payload) if isinstance(payload, str) else None
    if mosquitto:
        observations.append(_observation(
            KNOWN_PRODUCTS["mosquitto"], "Mosquitto", mosquitto.group(1),
            mqtt.get("host"), mqtt.get("port"), "MQTT $SYS/broker/version",
        ))
    return observations


def group_software(observations: list[dict]) -> list[dict]:
    """Merge observations of the same product and version (avoids duplicates)."""
    grouped: dict[tuple, dict] = {}
    for obs in observations:
        key = (obs["vendor"], obs["product"], obs["version"]) if obs["vendor"] else (
            None, obs["raw_product"], obs["raw_version"])
        entry = grouped.setdefault(key, {
            "vendor": obs["vendor"],
            "product": obs["product"],
            "version": obs["version"],
            "raw_product": obs["raw_product"],
            "observed_on": [],
        })
        place = {"host": obs["host"], "port": obs["port"], "source": obs["source"],
                 "raw": " ".join(str(part) for part in (obs["raw_product"], obs["raw_version"]) if part)}
        if place not in entry["observed_on"]:
            entry["observed_on"].append(place)
    return list(grouped.values())


# --------------------------------------------------------------------------
# 2. NVD download with cache, rate limiting and retries
# --------------------------------------------------------------------------

def _cache_path(cache_dir: Path, vendor: str, product: str) -> Path:
    safe = re.sub(r"[^a-z0-9_.-]", "_", f"{vendor}__{product}".lower())
    return cache_dir / f"nvd_{safe}.json"


def _read_cache(path: Path) -> dict | None:
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        return None
    return data


def _cache_is_fresh(data: dict, now: datetime) -> bool:
    try:
        fetched = datetime.fromisoformat(data["fetched_at"])
    except (KeyError, TypeError, ValueError):
        return False
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    return now - fetched < CACHE_TTL


def _http_get_json(url: str, headers: dict, timeout: float) -> dict:
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (fixed NVD URL)
        return json.loads(response.read().decode("utf-8"))


class NvdClient:
    """Small NVD CVE API client with a disk cache and polite rate limiting."""

    def __init__(self, cache_dir: Path | str | None = None, api_key: str | None = None,
                 fetch=None, sleep=time.sleep, now=None, allow_network: bool = True):
        self.cache_dir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.fetch = fetch or _http_get_json
        self.sleep = sleep
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.allow_network = allow_network and lookup_enabled()
        self.delay = DELAY_WITH_KEY if self.api_key else DELAY_WITHOUT_KEY
        self._last_request = None

    def _wait_turn(self):
        if self._last_request is not None:
            elapsed = time.monotonic() - self._last_request
            if elapsed < self.delay:
                self.sleep(self.delay - elapsed)
        self._last_request = time.monotonic()

    def _download(self, vendor: str, product: str) -> list[dict]:
        headers = {"User-Agent": "iot-security-scanner (student lab project)"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        vulnerabilities, start = [], 0
        while True:
            query = urllib.parse.urlencode({
                "virtualMatchString": f"cpe:2.3:a:{vendor}:{product}",
                "resultsPerPage": RESULTS_PER_PAGE,
                "startIndex": start,
            })
            url = f"{NVD_CVE_API}?{query}"
            page = None
            for attempt in range(MAX_RETRIES):
                self._wait_turn()
                try:
                    page = self.fetch(url, headers, REQUEST_TIMEOUT)
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code in (403, 429, 500, 502, 503, 504) and attempt + 1 < MAX_RETRIES:
                        self.sleep(self.delay * (attempt + 2))
                        continue
                    raise NvdLookupError(f"NVD returned HTTP {exc.code}") from exc
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    # No internet or DNS failure: retrying would only slow the scan down.
                    raise NvdLookupError(f"NVD is unreachable: {getattr(exc, 'reason', exc)}") from exc
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise NvdLookupError("NVD returned a malformed response") from exc
            if not isinstance(page, dict) or not isinstance(page.get("vulnerabilities"), list):
                raise NvdLookupError("NVD returned an unexpected response format")
            vulnerabilities.extend(page["vulnerabilities"])
            total = page.get("totalResults", len(vulnerabilities))
            start += page.get("resultsPerPage") or len(page["vulnerabilities"])
            if not page["vulnerabilities"] or start >= total:
                return vulnerabilities

    def product_cves(self, vendor: str, product: str) -> tuple[list[dict], str]:
        """Return (NVD vulnerability records, data origin) for one product."""
        path = _cache_path(self.cache_dir, vendor, product)
        cached = _read_cache(path)
        if cached and _cache_is_fresh(cached, self.now()):
            return cached["vulnerabilities"], "cache"
        if not self.allow_network:
            if cached:
                return cached["vulnerabilities"], "stale cache (offline)"
            raise NvdLookupError(
                "Not checked here: the scan ran without internet access (isolated lab network "
                "or IOT_CVE_LOOKUP=off). The host completes the lookup after a lab scan."
            )
        try:
            vulnerabilities = self._download(vendor, product)
        except NvdLookupError:
            if cached:
                return cached["vulnerabilities"], "stale cache (NVD unavailable)"
            raise
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            json.dump({"vendor": vendor, "product": product,
                       "fetched_at": self.now().isoformat(),
                       "vulnerabilities": vulnerabilities}, handle)
        return vulnerabilities, "NVD"


# --------------------------------------------------------------------------
# 3. Local version-range matching
# --------------------------------------------------------------------------

def _version_tuple(value) -> tuple[int, ...] | None:
    """Numeric version tuple, or None when the version has letters (rc, beta)."""
    if not isinstance(value, str) or not _EXACT_VERSION.match(value):
        return None
    parts = [int(part) for part in value.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _cpe_parts(criteria: str) -> list[str]:
    return criteria.split(":") if isinstance(criteria, str) else []


def _range_text(match: dict, cpe_version: str) -> str:
    bounds = []
    if match.get("versionStartIncluding"):
        bounds.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        bounds.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        bounds.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        bounds.append(f"< {match['versionEndExcluding']}")
    if bounds:
        return ", ".join(bounds)
    return "all versions" if cpe_version == "*" else cpe_version


def _fix_is_on_another_branch(match: dict, observed: tuple[int, ...]) -> bool:
    """True when the range ends in another major.minor series than observed.

    Example: "< 3.13.13" includes Python 3.12.16, although 3.12.14 already
    contains the backported fix.
    """
    end = _version_tuple(match.get("versionEndExcluding") or match.get("versionEndIncluding"))
    if end is None:
        return False
    return (end + (0, 0))[:2] != (observed + (0, 0))[:2]


def match_version(match: dict, vendor: str, product: str, version: str | None) -> tuple[str | None, str]:
    """Compare one NVD cpeMatch entry with an observed version.

    Returns (CONFIRMED | POTENTIAL | None, affected range text).
    """
    parts = _cpe_parts(match.get("criteria"))
    if len(parts) < 6 or parts[2] != "a" or parts[3] != vendor or parts[4] != product:
        return None, ""
    if match.get("vulnerable") is not True:
        return None, ""
    cpe_version = parts[5]
    affected = _range_text(match, cpe_version)
    observed = _version_tuple(version)
    if observed is None:
        return (POTENTIAL, affected) if version else (None, affected)

    if cpe_version not in ("*", "-"):
        listed = _version_tuple(cpe_version)
        if listed is None:
            return (POTENTIAL, affected) if cpe_version.startswith(version) else (None, affected)
        return (CONFIRMED, affected) if listed == observed else (None, affected)
    if cpe_version == "-":
        return None, affected

    bound_keys = ("versionStartIncluding", "versionStartExcluding",
                  "versionEndIncluding", "versionEndExcluding")
    if not any(match.get(key) for key in bound_keys):
        # "All versions" with no range is too broad to call confirmed.
        return POTENTIAL, affected
    for key in bound_keys:
        raw = match.get(key)
        if not raw:
            continue
        bound = _version_tuple(raw)
        if bound is None:
            return POTENTIAL, affected
        if key == "versionStartIncluding" and observed < bound:
            return None, affected
        if key == "versionStartExcluding" and observed <= bound:
            return None, affected
        if key == "versionEndIncluding" and observed > bound:
            return None, affected
        if key == "versionEndExcluding" and observed >= bound:
            return None, affected
    if _fix_is_on_another_branch(match, observed):
        # NVD names the fix for a different release series. The observed series
        # may have received the same fix, so the range alone proves nothing.
        return POTENTIAL, affected
    return CONFIRMED, affected


def _cvss(metrics: dict) -> dict:
    """Pick the newest CVSS score available (v4.0, v3.1, v3.0, then v2)."""
    for key, label in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                       ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = _list(_dict(metrics).get(key))
        if not entries:
            continue
        primary = next((e for e in entries if _dict(e).get("type") == "Primary"), entries[0])
        data = _dict(_dict(primary).get("cvssData"))
        severity = data.get("baseSeverity") or _dict(primary).get("baseSeverity")
        return {"cvss_version": label, "cvss_score": data.get("baseScore"),
                "severity": str(severity).upper() if severity else None}
    return {"cvss_version": None, "cvss_score": None, "severity": None}


def match_cves(records: list[dict], vendor: str, product: str, version: str | None) -> list[dict]:
    """Return the CVEs whose affected versions include the observed version."""
    results = {}
    for record in _list(records):
        cve = _dict(_dict(record).get("cve"))
        cve_id = cve.get("id")
        if not cve_id or cve.get("vulnStatus") == "Rejected":
            continue
        best, affected = None, []
        for configuration in _list(cve.get("configurations")):
            configuration = _dict(configuration)
            # "AND" means the product is only vulnerable on a specific platform.
            platform_bound = configuration.get("operator") == "AND"
            for node in _list(configuration.get("nodes")):
                for cpe_match in _list(_dict(node).get("cpeMatch")):
                    level, text = match_version(_dict(cpe_match), vendor, product, version)
                    if level is None:
                        continue
                    if platform_bound and level == CONFIRMED:
                        level = POTENTIAL
                    affected.append(text)
                    if best != CONFIRMED:
                        best = level
        if best is None:
            continue
        description = next((d.get("value") for d in _list(cve.get("descriptions"))
                            if _dict(d).get("lang") == "en"), "")
        references = [ref.get("url") for ref in _list(cve.get("references"))
                      if isinstance(ref, dict) and ref.get("url")][:MAX_REFERENCES]
        results[cve_id] = {
            "cve_id": cve_id,
            "match": best,
            "description": description,
            **_cvss(cve.get("metrics")),
            "affected_versions": sorted(set(affected)),
            "published": cve.get("published"),
            "nvd_url": NVD_DETAIL_URL + cve_id,
            "references": references,
        }
    order = {CONFIRMED: 0, POTENTIAL: 1}
    return sorted(results.values(),
                  key=lambda c: (order[c["match"]], -(c["cvss_score"] or 0), c["cve_id"]))


# --------------------------------------------------------------------------
# 4. Build the report section
# --------------------------------------------------------------------------

def _assess(entry: dict, client: NvdClient) -> dict:
    result = dict(entry)
    result.update({"status": NO_MATCH, "reason": "", "data_origin": None, "cves": []})
    name = " ".join(str(p) for p in (entry.get("raw_product"), entry.get("version")) if p)
    if not entry.get("vendor"):
        result["reason"] = (f"'{entry.get('raw_product')}' is not in the scanner's list of products to look up "
                            "(simulated, unknown and unlisted software is never matched to CVEs).")
        return result
    if not entry.get("version"):
        result["reason"] = "No version was observed, so affected versions cannot be checked."
        return result
    try:
        records, origin = client.product_cves(entry["vendor"], entry["product"])
    except NvdLookupError as exc:
        result.update({"status": NOT_CHECKED, "reason": str(exc)})
        return result
    result["data_origin"] = origin
    cves = match_cves(records, entry["vendor"], entry["product"], entry["version"])
    result["cves"] = cves
    if any(c["match"] == CONFIRMED for c in cves):
        result["status"] = CONFIRMED
        result["reason"] = f"{name} falls inside the affected version range of at least one CVE."
    elif cves:
        result["status"] = POTENTIAL
        result["reason"] = (f"{name} may be affected, but the NVD data is not precise enough "
                            "to confirm it (the fix is listed for another release series and may be "
                            "backported, or the range is platform-specific or unbounded).")
    else:
        result["reason"] = f"No NVD CVE lists {name} as an affected version."
    return result


def build_cve_mapping(evidence: dict, client: NvdClient | None = None) -> dict:
    """Return the ``cve_mapping`` report section for the given scan evidence."""
    client = client or NvdClient()
    software = [_assess(entry, client) for entry in group_software(collect_software(evidence))]
    statuses = [item["status"] for item in software]
    unique = {}
    for item in software:
        for cve in item["cves"]:
            current = unique.get(cve["cve_id"])
            if current != CONFIRMED:
                unique[cve["cve_id"]] = cve["match"]
    looked_up = [item["status"] for item in software if item.get("vendor") and item.get("version")]
    if looked_up and all(status == NOT_CHECKED for status in looked_up):
        overall = NOT_CHECKED
    elif NOT_CHECKED in statuses:
        overall = "partial"
    else:
        overall = "completed"
    return {
        "source": SOURCE_NAME,
        "status": overall,
        "checked_at": client.now().isoformat(),
        "api_key_used": bool(client.api_key),
        "software": software,
        "summary": {
            "software_checked": len(software),
            "confirmed_cves": sum(1 for m in unique.values() if m == CONFIRMED),
            "potential_cves": sum(1 for m in unique.values() if m == POTENTIAL),
            "software_with_confirmed_cves": statuses.count(CONFIRMED),
            "software_no_reliable_match": statuses.count(NO_MATCH),
            "software_not_checked": statuses.count(NOT_CHECKED),
        },
        "note": ("A CVE matches the reported software version; it does not prove the "
                 "vulnerable feature is used or reachable on the device."),
    }


def _finding_location(finding: dict, report: dict) -> str | None:
    target = finding.get("target")
    if not isinstance(target, str):
        return None
    if re.fullmatch(r"[^:\s]+:\d+", target):
        return target
    for item in _list(_dict(report.get("scan_metadata")).get("http")):
        if isinstance(item, dict) and item.get("device") == target:
            parsed = urllib.parse.urlparse(str(item.get("base_url", "")))
            if parsed.hostname and parsed.port:
                return f"{parsed.hostname}:{parsed.port}"
    return None


def attach_cve_references(report: dict) -> None:
    """Add ``cve_references`` to findings on the same host:port as matched software."""
    by_location: dict[str, list[dict]] = {}
    for item in _list(_dict(report.get("cve_mapping")).get("software")):
        if item.get("status") not in (CONFIRMED, POTENTIAL):
            continue
        for place in item.get("observed_on", []):
            location = f"{place.get('host')}:{place.get('port')}"
            by_location.setdefault(location, []).append({
                "software": f"{item.get('raw_product')} {item.get('version')}",
                "status": item["status"],
                "cve_ids": [c["cve_id"] for c in item["cves"]],
                "confirmed_cve_ids": [c["cve_id"] for c in item["cves"] if c["match"] == CONFIRMED],
                "potential_cve_ids": [c["cve_id"] for c in item["cves"] if c["match"] == POTENTIAL],
            })
    for finding in _list(report.get("findings")):
        if not isinstance(finding, dict):
            continue
        finding.pop("cve_references", None)
        location = _finding_location(finding, report)
        if location in by_location:
            finding["cve_references"] = by_location[location]


def enrich_report(report: dict, client: NvdClient | None = None,
                  allow_network: bool = True) -> dict:
    """Add ``cve_mapping`` and ``cve_references`` to a report in place."""
    client = client or NvdClient(allow_network=allow_network)
    report["cve_mapping"] = build_cve_mapping(_dict(report.get("evidence")), client)
    attach_cve_references(report)
    return report


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
    tmp.replace(path)


def enrich_saved_report(report_path: Path | str, history_dir: Path | str | None = None,
                        client: NvdClient | None = None) -> dict:
    """Complete the CVE mapping of a saved report and its scan-history copy.

    Used on the host after a container scan, because the lab network has no
    internet access. Only ``cve_mapping`` and ``cve_references`` change.
    """
    path = Path(report_path)
    with path.open(encoding="utf-8") as handle:
        report = json.load(handle)
    if not isinstance(report, dict) or not report.get("scan_id"):
        raise ValueError("Not a scan report with a scan_id.")
    enrich_report(report, client=client)
    _write_json(path, report)

    history_path = Path(history_dir or DEFAULT_HISTORY_DIR) / f"{report['scan_id']}.json"
    if history_path.exists():
        with history_path.open(encoding="utf-8") as handle:
            history_copy = json.load(handle)
        if isinstance(history_copy, dict) and history_copy.get("scan_id") == report["scan_id"]:
            history_copy["cve_mapping"] = report["cve_mapping"]
            for saved, updated in zip(_list(history_copy.get("findings")), report["findings"]):
                if isinstance(saved, dict) and saved.get("finding_id") == updated.get("finding_id"):
                    saved.pop("cve_references", None)
                    if "cve_references" in updated:
                        saved["cve_references"] = updated["cve_references"]
            _write_json(history_path, history_copy)
    return report


def print_summary(mapping: dict) -> None:
    summary = _dict(mapping.get("summary"))
    print(f"=== CVE Mapping ({mapping.get('source')}) - status: {mapping.get('status')} ===")
    for item in _list(mapping.get("software")):
        where = ", ".join(f"{p['host']}:{p['port']}" for p in item.get("observed_on", []))
        label = " ".join(str(p) for p in (item.get("raw_product"), item.get("version")) if p)
        print(f"  {label} [{where}] -> {item['status']}: {len(item['cves'])} CVE(s). {item['reason']}")
    print(f"Confirmed CVEs: {summary.get('confirmed_cves', 0)} | "
          f"Potential: {summary.get('potential_cves', 0)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Add NVD CVE mapping to a saved scan report.")
    parser.add_argument("report", help="Path to a JSON report in reports/generated/")
    args = parser.parse_args()
    updated = enrich_saved_report(args.report)
    print_summary(updated["cve_mapping"])
