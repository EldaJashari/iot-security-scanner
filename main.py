from scanner import device_fingerprinting
from scanner import baseline_checker
"""Main entry point for the IoT Security Scanner."""

from scanner import http_scanner
from scanner import mqtt_scanner
from scanner import network_scanner
from scanner import risk_analyzer
from scanner import report_generator
from scanner import scan_history


def run_full_scan():
    print("\n" + "=" * 55)
    print("          IoT SECURITY SCANNER")
    print("=" * 55)

    # 1. Network discovery
    print("\n[1/4] Running Network Scanner...")
    network_results = network_scanner.scan_network()
    network_scanner.print_summary(network_results)

    # 2. HTTP security checks
    print("\n[2/4] Running HTTP Scanner...")
    http_results = http_scanner.scan_all_devices()
    http_scanner.print_summary(http_results)

    # 3. MQTT security checks
    print("\n[3/4] Running MQTT Scanner...")
    # The lab sensor publishes every five seconds; observe long enough to catch
    # a normal telemetry interval without creating another broker connection.
    mqtt_results = mqtt_scanner.scan_mqtt_broker(listen_seconds=6)
    mqtt_scanner.print_summary(mqtt_results)

    # Reuse the MQTT scanner's bounded sensor-topic capture for inventory.
    inventory = device_fingerprinting.identify_devices(
        network_results, mqtt_results, http_results
    )
    device_fingerprinting.print_inventory(inventory)

    # Evaluate existing HTTP and MQTT evidence without additional network checks.
    baseline = baseline_checker.evaluate_baseline(http_results, mqtt_results)
    baseline_checker.print_baseline(baseline)

    # 4. Combine and classify security findings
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
            "target": f"{mqtt_results['host']}:{mqtt_results['port']}",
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
        },
        baseline=baseline,
    )
    report = scan_history.record_scan(report)

    report_path = report_generator.save_report(report)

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


if __name__ == "__main__":
    run_full_scan()
