# CVE Mapping (NIST NVD)

The scanner maps the software versions it detects to known CVEs using the
[NIST National Vulnerability Database (NVD) CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities).
Module: `scanner/cve_mapper.py`. Tests: `tests/test_cve_mapper.py`.

## What it does

1. **Collects software** that the scan already observed, with no extra scanning:
   - Nmap service detection: product, version and extra info (for example the Python runtime behind an HTTP service).
   - The MQTT scanner's `$SYS/broker/version` reading (for example `mosquitto version 2.0.18`).
2. **Normalises** each product to an NVD vendor and product (`KNOWN_PRODUCTS` in the module). Only real, well-known products are looked up (Mosquitto, Python, OpenSSH, nginx, Apache httpd and a few others). Simulated lab devices and invented firmware versions are never looked up, so they can never receive unrelated CVEs.
3. **Downloads** the product's CVEs from NVD once (`virtualMatchString=cpe:2.3:a:<vendor>:<product>`) and caches them for 24 hours in `.cve_cache/`.
4. **Checks the observed version locally** against every CVE's affected version ranges (`versionStartIncluding`, `versionEndExcluding` and so on), and removes duplicates.
5. **Classifies** each software item:

| Result | Meaning |
| --- | --- |
| Confirmed match | The exact observed version is inside a CVE's affected range. |
| Potential match | NVD data is not precise enough to confirm it (the fix is listed for another release series, affected only on a specific platform, "all versions" with no range, or a version with letters such as `rc1`). |
| No reliable match | Not a recognised real product, no version observed, or no CVE lists this version. |
| Not checked | NVD could not be reached and no cached data exists. |

Release series matter: NVD may say "< 3.13.13" while the same fix was also backported to 3.12.14. Python 3.12.16 is inside that range but already fixed, so such CVEs are reported as *potential*. Check the product's changelog to confirm or dismiss them.

A confirmed match means the reported version is listed as affected. It does not prove that the vulnerable feature is used or reachable on the device.

## Where the results appear

- **JSON report:** a new `cve_mapping` section with the source, status, check time, every software item (where it was seen, how it was detected, result, reason) and each CVE (ID, description, CVSS score and severity, affected versions, NVD link, references).
- **Findings:** findings on the same `host:port` as matched software get a `cve_references` field (confirmed and potential CVE IDs). Finding severities, the severity summary and scan-history change detection are not changed.
- **Dashboard:** a new **CVE Mapping** page (summary cards, a software table and the CVE details), plus a "Related CVEs" line when you inspect a finding.

## Where the lookup runs

The IoT lab network is `internal: true`, so the scanner container has no internet access.

- **IoT Lab (Docker) mode:** the container records the CVE mapping as *not checked*. After the scan, `docker_launcher.run_container_scan()` completes the lookup on the host and updates the saved report and its `reports/history/` copy.
- **Ordinary network mode / `python main.py`:** the lookup runs directly during the scan.

## Settings

| Setting | Effect |
| --- | --- |
| `NVD_API_KEY` (environment variable) | Optional free key from NVD. Raises the limit from 5 to 50 requests per 30 seconds. |
| `IOT_CVE_LOOKUP=off` | Turns NVD lookups off (offline demos). Cached data is still used. |

Without a key the module waits 6 seconds between NVD requests. Rate-limit and server errors (403, 429, 5xx) are retried. If there is no internet it fails immediately, falls back to the cache if one exists, and otherwise marks the item *not checked*.

## Useful commands

Run the CVE mapping again on an existing report (for example after the scan ran offline):

```bash
python -m scanner.cve_mapper reports/generated/<report>.json
```

Run the tests:

```bash
python -m unittest tests.test_cve_mapper -v
```

Clear the cache to force fresh NVD data: delete the `.cve_cache/` folder.

## Expected results in the lab

- **Mosquitto broker:** the only lab software with a real product and version. It is detected by Nmap and by the MQTT `$SYS` topic, and NVD is checked for that exact version.
- **HTTP devices (camera, gateway, thermostat):** Nmap reports Python's built-in HTTP server. The Python runtime version is checked as a real product; the device firmware versions are synthetic and are not looked up.
- **Unknown or synthetic products:** always "No reliable match", never sent to NVD.
