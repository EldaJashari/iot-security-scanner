
"""Network Scanner.

Uses Nmap to discover open ports and identify services
on the simulated local IoT environment.
"""

import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

DEFAULT_TARGET = "127.0.0.1"
DEFAULT_PORTS = "1883,8080,8081"


def scan_network(
    target: str = DEFAULT_TARGET,
    ports: str = DEFAULT_PORTS,
    timeout: int = 60,
) -> dict:
    """Run Nmap and return structured network scan results."""

    if target != "127.0.0.1":
        raise ValueError("This scanner is restricted to the local lab.")

    command = [
        "nmap",
        "-sV",
        "-p", ports,
        "-oX", "-",
        target,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "Nmap scan failed.")

        root = ET.fromstring(result.stdout)

    except subprocess.TimeoutExpired:
        raise RuntimeError("Nmap scan timed out.")
    except FileNotFoundError:
        raise RuntimeError("Nmap is not installed or not in PATH.")
    except ET.ParseError:
        raise RuntimeError("Could not parse Nmap XML output.")

    open_ports = []
    findings = []

    for host in root.findall("host"):
        for port in host.findall(".//port"):
            state = port.find("state")

            if state is None or state.get("state") != "open":
                continue

            service = port.find("service")
            port_number = int(port.get("portid"))
            protocol = port.get("protocol", "tcp")

            service_info = {
                "name": service.get("name") if service is not None else "unknown",
                "product": service.get("product") if service is not None else None,
                "version": service.get("version") if service is not None else None,
            }

            open_port = {
                "port": port_number,
                "protocol": protocol,
                "service": service_info,
            }

            open_ports.append(open_port)

            findings.append({
                "type": "network_open_port",
                "target": target,
                "port": port_number,
                "protocol": protocol,
                "detail": (
                    f"Port {port_number}/{protocol} is open. "
                    f"Service: {service_info['name']} "
                    f"{service_info['product'] or ''} "
                    f"{service_info['version'] or ''}".strip()
                ),
                "evidence": service_info,
                "confirmed": True,
            })

    return {
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "open_ports": open_ports,
        "findings": findings,
        "summary": {
            "total_open_ports": len(open_ports),
            "total_findings": len(findings),
        },
    }


def print_summary(scan_result: dict) -> None:
    print(f"=== Network Scan ({scan_result['target']}) ===")
    print(f"Open ports: {scan_result['summary']['total_open_ports']}")

    for port in scan_result["open_ports"]:
        service = port["service"]
        print(
            f"  {port['port']}/{port['protocol']} open - "
            f"{service['name']} "
            f"{service['product'] or ''} "
            f"{service['version'] or ''}"
        )

    print(f"\nFindings count: {scan_result['summary']['total_findings']}")


if __name__ == "__main__":
    results = scan_network()
    print_summary(results)

