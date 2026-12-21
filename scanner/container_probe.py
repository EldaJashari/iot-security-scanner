"""Stage 2 runtime network and mounted-report validation."""

import ipaddress
import json
import os
from pathlib import Path
import subprocess
import socket
import sys


EXPECTED_NETWORK = "iot-security-lab"
EXPECTED_SERVICE_PORTS = (1883, 8080, 8081)
REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"


def _required_environment(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required launcher metadata: {name}.")
    return value


def validate_runtime_network() -> tuple[ipaddress.IPv4Network, tuple[str, ...], tuple[dict, ...]]:
    """Check launcher metadata against this container's address and routes."""
    if _required_environment("IOT_LAB_NETWORK_NAME") != EXPECTED_NETWORK:
        raise RuntimeError("Launcher network name does not match the intended IoT lab.")
    if not _required_environment("IOT_LAB_NETWORK_ID"):
        raise RuntimeError("Launcher supplied no Docker network ID.")
    if _required_environment("IOT_LAB_INTERNAL").lower() != "true":
        raise RuntimeError("Launcher metadata does not confirm an internal Docker network.")

    try:
        subnet = ipaddress.ip_network(_required_environment("IOT_LAB_SUBNET"), strict=True)
        addresses_raw = json.loads(_required_environment("IOT_LAB_ADDRESSES"))
        device_endpoints_raw = json.loads(os.environ.get("IOT_LAB_DEVICE_ENDPOINTS", "[]"))
    except (ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError("Launcher supplied invalid subnet or endpoint metadata.") from exc
    if not isinstance(subnet, ipaddress.IPv4Network):
        raise RuntimeError("The scanner only accepts an IPv4 lab subnet.")
    if not isinstance(addresses_raw, list) or not addresses_raw:
        raise RuntimeError("Launcher supplied no connected container addresses.")

    addresses = []
    for raw in addresses_raw:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise RuntimeError("Launcher supplied an invalid connected container address.") from exc
        if not isinstance(address, ipaddress.IPv4Address) or address not in subnet:
            raise RuntimeError("Launcher supplied a target outside the validated lab subnet.")
        if str(address) in addresses:
            raise RuntimeError("Launcher supplied duplicate connected container addresses.")
        addresses.append(str(address))

    if not isinstance(device_endpoints_raw, list):
        raise RuntimeError("Launcher supplied invalid device identity metadata.")
    device_endpoints = []
    for endpoint in device_endpoints_raw:
        if not isinstance(endpoint, dict):
            raise RuntimeError("Launcher supplied invalid device identity metadata.")
        device_id, raw_ip = endpoint.get("device_id"), endpoint.get("ip_address")
        try:
            address = ipaddress.ip_address(raw_ip)
        except (TypeError, ValueError) as exc:
            raise RuntimeError("Launcher supplied invalid device endpoint IP.") from exc
        if (not isinstance(device_id, str) or not device_id.strip()
                or not isinstance(address, ipaddress.IPv4Address) or address not in subnet
                or str(address) not in addresses):
            raise RuntimeError("Launcher supplied invalid device identity endpoint.")
        device_endpoints.append({"device_id": device_id, "ip_address": str(address)})

    try:
        interfaces = json.loads(subprocess.run(
            ["ip", "-j", "-4", "address", "show"],
            capture_output=True, text=True, timeout=5, check=True,
        ).stdout)
        routes = json.loads(subprocess.run(
            ["ip", "-j", "-4", "route", "show"],
            capture_output=True, text=True, timeout=5, check=True,
        ).stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        raise RuntimeError("Could not inspect the scanner container's IPv4 interfaces and routes.") from exc

    matching_interfaces = []
    for interface in interfaces:
        for info in interface.get("addr_info", []):
            if info.get("family") != "inet" or not info.get("local"):
                continue
            try:
                interface_network = ipaddress.ip_interface(
                    f"{info['local']}/{info['prefixlen']}"
                ).network
            except (KeyError, ValueError):
                continue
            if interface_network == subnet:
                matching_interfaces.append(interface.get("ifname"))
    matching_interfaces = [name for name in matching_interfaces if name]
    if not matching_interfaces:
        raise RuntimeError("Scanner interface address does not belong to the launcher-validated subnet.")

    has_matching_route = any(
        route.get("dst") == str(subnet) and route.get("dev") in matching_interfaces
        for route in routes
    )
    if not has_matching_route:
        raise RuntimeError("Scanner routing table has no connected route for the validated lab subnet.")
    return subnet, tuple(addresses), tuple(device_endpoints)


def probe_services(addresses: tuple[str, ...], timeout: float = 1.0) -> dict:
    results = []
    for address in addresses:
        for port in EXPECTED_SERVICE_PORTS:
            reachable = False
            try:
                with socket.create_connection((address, port), timeout=timeout):
                    reachable = True
            except OSError:
                pass
            results.append({"address": address, "port": port, "reachable": reachable})

    for port in EXPECTED_SERVICE_PORTS:
        if not any(item["port"] == port and item["reachable"] for item in results):
            raise RuntimeError(f"No connected lab endpoint responded on expected TCP port {port}.")
    return {"connections": results}


def run_validation() -> dict:
    subnet, addresses, _ = validate_runtime_network()
    result = {
        "network": EXPECTED_NETWORK,
        "subnet": str(subnet),
        "connected_addresses": list(addresses),
        **probe_services(addresses),
    }
    marker_name = _required_environment("IOT_SCANNER_MARKER")
    if Path(marker_name).name != marker_name or not marker_name.startswith(".scanner-stage2-"):
        raise RuntimeError("Invalid scanner validation marker path.")
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    with (REPORTS_DIR / marker_name).open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
    print(json.dumps(result, sort_keys=True))
    return result


if __name__ == "__main__":
    try:
        run_validation()
    except RuntimeError as exc:
        print(f"Scanner container validation failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
