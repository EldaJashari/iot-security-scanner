from scanner import device_fingerprinting
from scanner import baseline_checker
"""Main entry point for the IoT Security Scanner."""

import threading
import os

from scanner import http_scanner
from scanner import mqtt_scanner
from scanner import network_scanner
from scanner import risk_analyzer
from scanner import report_generator
from scanner import scan_history
from scanner import container_probe
from scanner import cve_mapper
from scanner import device_availability


def _service_targets(network_results):
    """Build protocol checks from Nmap-confirmed endpoint/service evidence."""
    http_targets = []
    broker = None
    for item in network_results.get("open_ports", []):
        service = item.get("service", {})
        host, port = item.get("target", network_results["target"]), item["port"]
        name = (service.get("name") or "").lower()
        if host and (port == 1883 or "mqtt" in name):
            broker = (host, port)
        if name in ("http", "https", "http-proxy") or port in (8080, 8081):
            profile = device_fingerprinting.DEVICE_PROFILES.get(port, {})
            hinted_name = profile.get("device_name", "Discovered HTTP Device")
            http_targets.append({"name": hinted_name, "base_url": f"http://{host}:{port}",
                                 "endpoints": ["/", "/status", "/config", "/devices", "/snapshot"]})
    return http_targets, broker


class ScanAlreadyRunningError(RuntimeError):
    """Raised when another scan is already executing in this process."""


_SCAN_LOCK = threading.Lock()


def _run_scan_workflow(progress_callback=None):
    """Run the complete scan workflow and return the saved report data.

    ``progress_callback`` is an optional callable receiving short status text.
    """
    def progress(message):
        if progress_callback is not None:
            progress_callback(message)

    print("\n" + "=" * 55)
    print("          IoT SECURITY SCANNER")
    print("=" * 55)

    # 1. Network discovery
    progress("Discovering local network services")
    print("\n[1/4] Running Network Scanner...")
    # Container launches carry authoritative metadata from the host-side Docker
    # inspector. Direct legacy local use stays confined to loopback.
    dynamic_lab = bool(os.environ.get("IOT_LAB_SUBNET") and os.environ.get("IOT_LAB_ADDRESSES"))
    if dynamic_lab:
        subnet, addresses, device_endpoints = container_probe.validate_runtime_network()
        network_results = network_scanner.scan_network(subnet=str(subnet), addresses=addresses)
    else:
        device_endpoints = ()
        network_results = network_scanner.scan_network()
    network_scanner.print_summary(network_results)

    # 2. HTTP security checks
    progress("Checking HTTP device endpoints")
    print("\n[2/4] Running HTTP Scanner...")
    http_targets, broker = _service_targets(network_results)
    http_results = http_scanner.scan_all_devices(targets=http_targets)
    http_scanner.print_summary(http_results)

    # 3. MQTT security checks
    progress("Checking MQTT broker security")
    print("\n[3/4] Running MQTT Scanner...")
    # The lab sensor publishes every five seconds; observe long enough to catch
    # a normal telemetry interval without creating another broker connection.
    if broker:
        mqtt_results = mqtt_scanner.scan_mqtt_broker(
            host=broker[0], port=broker[1], listen_seconds=6,
        )
    elif dynamic_lab:
        mqtt_results = {"target_name": "MQTT Broker", "host": "not-discovered",
                        "port": mqtt_scanner.DEFAULT_PORT, "reachable": False,
                        "checks": {}, "findings": [], "error": "No MQTT broker service was discovered."}
    else:
        mqtt_results = mqtt_scanner.scan_mqtt_broker(listen_seconds=6)
    mqtt_scanner.print_summary(mqtt_results)

    # Reuse the MQTT scanner's bounded sensor-topic capture for inventory.
    inventory = device_fingerprinting.identify_devices(
        network_results, mqtt_results, http_results, device_endpoints
    )
    device_fingerprinting.print_inventory(inventory)

    # Evaluate existing HTTP and MQTT evidence without additional network checks.
    baseline = baseline_checker.evaluate_baseline(http_results, mqtt_results)
    baseline_checker.print_baseline(baseline)

    # 4. Combine and classify security findings
    progress("Analyzing findings and recording scan history")
    print("\n[4/4] Analyzing security findings...")

    all_findings = []

    for device in http_results:
        for finding in device["findings"]:
            finding = finding.copy()
            finding["target"] = device["target_name"]
            all_findings.append(finding)

    all_findings.extend(mqtt_results.get("findings", []))

    classified_findings = risk_analyzer.analyze_findings(all_findings)
    risk_summary = {
        level: sum(1 for f in classified_findings if f["severity"] == level)
        for level in ("High", "Medium", "Low")
    }

    # Network ports are recorded as asset inventory,
    # not automatically classified as security vulnerabilities.
    scan_metadata = {
        "network": {
            "target": network_results["target"],
            "open_ports": network_results["open_ports"],
            "summary": network_results["summary"],
        },
        "http": [
            {
                "device": device["target_name"],
                "base_url": device["base_url"],
                "reachable": device["reachable"],
            }
            for device in http_results
        ],
        "mqtt": {
            "target": (f"{mqtt_results['host']}:{mqtt_results['port']}"
                       if mqtt_results.get("host") else "not-discovered"),
            "reachable": mqtt_results["reachable"],
        },
        "inventory": inventory,
    }

    report = report_generator.generate_report(
        device="IoT Lab",
        findings=classified_findings,
        scan_metadata=scan_metadata,
        inventory=inventory,
        evidence={
            "network": network_results or {},
            "http": http_results or [],
            "mqtt": mqtt_results or {},
            # Docker's own list of connected lab devices (IoT Lab mode only).
            **({"lab_endpoints": [dict(item) for item in device_endpoints]} if dynamic_lab else {}),
        },
        baseline=baseline,
    )

    # 5. CVE mapping (NVD). Inside the isolated lab container there is no
    # internet, so it is recorded as not checked and the host completes it.
    progress("Mapping detected software versions to CVEs (NVD)")
    try:
        cve_mapper.enrich_report(report, allow_network=not dynamic_lab)
        cve_mapper.print_summary(report["cve_mapping"])
    except Exception as exc:  # CVE mapping must never break a scan.
        report["cve_mapping"] = {"source": cve_mapper.SOURCE_NAME, "status": "error",
                                 "error": str(exc), "software": [], "summary": {}}
    report = scan_history.record_scan(report)
    if report.get("availability"):
        device_availability.print_summary(report["availability"])

    report_path = report_generator.save_report(report)
    report["report_path"] = str(report_path)

    print("\n" + "=" * 55)
    print("              FINAL SCAN SUMMARY")
    print("=" * 55)
    print(f"Devices detected: {inventory['detected_devices']} of {inventory['total_devices']}")
    print(f"Open network ports: {network_results['summary']['total_open_ports']}")
    print(f"Total security findings: {len(classified_findings)}")
    print(f"High:   {risk_summary.get('High', 0)}")
    print(f"Medium: {risk_summary.get('Medium', 0)}")
    print(f"Low:    {risk_summary.get('Low', 0)}")
    print(f"\nReport saved to: {report_path}")
    print("=" * 55)

    return report


def run_scan(progress_callback=None):
    """Run one scan at a time, shared by the CLI and dashboard."""
    if not _SCAN_LOCK.acquire(blocking=False):
        raise ScanAlreadyRunningError("A scan is already running. Wait for it to finish before starting another.")
    try:
        return _run_scan_workflow(progress_callback=progress_callback)
    finally:
        _SCAN_LOCK.release()


def run_full_scan():
    """Backward-compatible CLI entry point for the complete scan."""
    return run_scan()


if __name__ == "__main__":
    import json
    print(json.dumps(run_full_scan(), sort_keys=True))
