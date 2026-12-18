"""Device Fingerprinting and Inventory."""

from datetime import datetime, timezone


DEVICE_PROFILES = {
    1883: {
        "device_name": "MQTT Broker",
        "device_type": "IoT Communication Server",
    },
    8080: {
        "device_name": "IoT Camera",
        "device_type": "IoT Camera",
    },
    8081: {
        "device_name": "IoT Gateway",
        "device_type": "IoT Gateway",
    },
}


def identify_devices(network_results: dict) -> dict:
    """Identify IoT devices using discovered network services."""

    inventory = []

    for port_info in network_results["open_ports"]:
        port = port_info["port"]
        service = port_info["service"]

        profile = DEVICE_PROFILES.get(port)

        if profile is None:
            device_name = "Unknown Device"
            device_type = "Unknown"
        else:
            device_name = profile["device_name"]
            device_type = profile["device_type"]

        product = service.get("product")
        version = service.get("version")

        inventory.append({
            "device_name": device_name,
            "device_type": device_type,
            "ip_address": network_results["target"],
            "port": port,
            "protocol": port_info["protocol"],
            "service": service["name"],
            "product": product,
            "version": version,
            "status": "Reachable",
        })

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "total_devices": len(inventory),
        "devices": inventory,
    }


def print_inventory(inventory: dict) -> None:
    """Display discovered IoT device inventory."""

    print("\n=== IoT DEVICE INVENTORY ===")
    print(f"Total devices identified: {inventory['total_devices']}")

    for device in inventory["devices"]:
        print(f"\nDevice: {device['device_name']}")
        print(f"Type: {device['device_type']}")
        print(f"IP Address: {device['ip_address']}")
        print(f"Port: {device['port']}/{device['protocol']}")
        print(f"Service: {device['service']}")
        print(f"Product: {device['product'] or 'Unknown'}")
        print(f"Version: {device['version'] or 'Unknown'}")
        print(f"Status: {device['status']}")

