"""Bounded Nmap discovery for endpoints on the validated IoT lab network."""

import ipaddress
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

DEFAULT_TARGET = "127.0.0.1"  # Backward-compatible isolated unit/manual use.
DEFAULT_PORTS = "top-1000"


def _validated_targets(subnet: str, addresses) -> tuple[str, ...]:
    try:
        network = ipaddress.ip_network(subnet, strict=True)
    except ValueError as exc:
        raise ValueError("Invalid validated lab subnet.") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Only a validated IPv4 lab subnet is supported.")
    if not isinstance(addresses, (list, tuple)) or not addresses:
        raise ValueError("At least one launcher-supplied endpoint address is required.")
    targets = []
    for raw in addresses:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ValueError("Invalid endpoint address.") from exc
        if not isinstance(address, ipaddress.IPv4Address) or address not in network:
            raise ValueError("Endpoint address is outside the validated lab subnet.")
        if address in (network.network_address, network.broadcast_address):
            raise ValueError("Endpoint address is not usable in the validated lab subnet.")
        if str(address) in targets:
            raise ValueError("Duplicate endpoint address.")
        targets.append(str(address))
    return tuple(targets)


def _nmap(command: list[str], timeout: int) -> ET.Element:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "Nmap scan failed.")
        return ET.fromstring(result.stdout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Nmap scan timed out.") from exc
    except FileNotFoundError as exc:
        raise RuntimeError("Nmap is not installed or not in PATH.") from exc
    except ET.ParseError as exc:
        raise RuntimeError("Could not parse Nmap XML output.") from exc


def _host_address(host: ET.Element) -> str | None:
    for address in host.findall("address"):
        if address.get("addrtype") == "ipv4":
            return address.get("addr")
    return None


def scan_network(target: str = DEFAULT_TARGET, ports: str = DEFAULT_PORTS, timeout: int = 60,
                 *, subnet: str | None = None, addresses=None) -> dict:
    """Probe only supplied endpoints, then identify services on responsive hosts."""
    if addresses is None:
        if target != DEFAULT_TARGET:
            raise ValueError("This scanner accepts only launcher-validated lab endpoints.")
        targets = (DEFAULT_TARGET,)
        scope = DEFAULT_TARGET
    else:
        if subnet is None:
            raise ValueError("A validated lab subnet is required with endpoint addresses.")
        targets = _validated_targets(subnet, addresses)
        scope = str(ipaddress.ip_network(subnet, strict=True))

    # Nmap host discovery is bounded to Docker's connected endpoint list.
    discovery = _nmap(["nmap", "-sn", "-n", "-oX", "-", *targets], timeout)
    active = {_host_address(host) for host in discovery.findall("host")
              if host.find("status") is not None and host.find("status").get("state") == "up"}
    active.intersection_update(targets)
    open_ports = []
    findings = []
    port_selection = ["--top-ports", "1000"] if ports == "top-1000" else ["-p", ports]
    service_scans = []
    if active:
        service_scans.append(_nmap(["nmap", "-sV", "-n", *port_selection, "-oX", "-", *sorted(active)], timeout))
        # Nmap's top-1000 list does not reliably include the lab's MQTT port.
        # Explicitly probe 1883 on the same active, launcher-supplied hosts.
        service_scans.append(_nmap(["nmap", "-sT", "-Pn", "-n", "-p", "1883", "-oX", "-", *sorted(active)], timeout))
    seen_ports = set()
    for services in service_scans:
        for host in services.findall("host"):
            host_ip = _host_address(host)
            if host_ip not in active:
                continue
            for port in host.findall(".//port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                service = port.find("service")
                number = int(port.get("portid"))
                identity = (host_ip, port.get("protocol", "tcp"), number)
                if identity in seen_ports:
                    continue
                seen_ports.add(identity)
                info = {"name": service.get("name") if service is not None else "unknown",
                        "product": service.get("product") if service is not None else None,
                        "version": service.get("version") if service is not None else None,
                        "extrainfo": service.get("extrainfo") if service is not None else None}
                item = {"target": host_ip, "port": number,
                        "protocol": port.get("protocol", "tcp"), "service": info}
                open_ports.append(item)
                findings.append({"type": "network_open_port", "target": host_ip, "port": number,
                                 "protocol": item["protocol"],
                                 "detail": f"Port {number}/{item['protocol']} is open. Service: {info['name']} {info['product'] or ''} {info['version'] or ''}".strip(),
                                 "evidence": info, "confirmed": True})
    hosts = [{"address": address, "status": "active" if address in active else "inactive"}
             for address in targets]
    return {"target": scope, "scanned_at": datetime.now(timezone.utc).isoformat(),
            "hosts": hosts, "active_hosts": sorted(active), "open_ports": open_ports,
            "findings": findings,
            "summary": {"total_hosts": len(hosts), "active_hosts": len(active),
                        "total_open_ports": len(open_ports), "total_findings": len(findings)}}


def print_summary(scan_result: dict) -> None:
    print(f"=== Network Scan ({scan_result['target']}) ===")
    print(f"Active hosts: {scan_result['summary'].get('active_hosts', 0)}")
    print(f"Open ports: {scan_result['summary']['total_open_ports']}")
    for port in scan_result["open_ports"]:
        service = port["service"]
        print(f"  {port.get('target', scan_result['target'])} {port['port']}/{port['protocol']} open - {service['name']} {service['product'] or ''} {service['version'] or ''}")
    print(f"\nFindings count: {scan_result['summary']['total_findings']}")


if __name__ == "__main__":
    print_summary(scan_network())
