"""Device fingerprinting and inventory for the local IoT lab."""

import json
import math
from datetime import datetime, timezone


LOCAL_TARGET = "127.0.0.1"  # Legacy fallback for direct isolated use.
SENSOR_TOPIC = "iot/sensor/data"
THERMOSTAT_DEVICE_ID = "smart-thermostat-01"
THERMOSTAT_TOPIC = f"iot/thermostat/{THERMOSTAT_DEVICE_ID}/data"
NEW_DEVICES = {
    "smart-door-lock-01": ("Smart Door Lock", "smart_door_lock", "iot/door-lock/smart-door-lock-01/data"),
    "motion-detector-01": ("Motion Detector", "motion_detector", "iot/motion-detector/motion-detector-01/data"),
    "smart-plug-01": ("Smart Plug", "smart_plug", "iot/smart-plug/smart-plug-01/data"),
}

def _device_telemetry(device_id, sample):
    if not isinstance(sample, dict) or sample.get("topic") != NEW_DEVICES[device_id][2]: return None
    try: value = json.loads(sample.get("payload", ""))
    except (TypeError, json.JSONDecodeError): return None
    if not isinstance(value, dict) or value.get("device_id") != device_id or value.get("device_type") != NEW_DEVICES[device_id][1]: return None
    ts = value.get("timestamp")
    if not isinstance(ts, str): return None
    try: timestamp = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError: return None
    if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp): return None
    if device_id == "smart-door-lock-01" and value.get("state") not in ("locked", "unlocked"): return None
    if device_id == "smart-plug-01" and (value.get("state") not in ("on", "off") or not _is_finite_number(value.get("power_w")) or value["power_w"] != (42.0 if value.get("state") == "on" else 0.0)): return None
    if device_id == "motion-detector-01":
        motion = value.get("motion_detected")
        expected = ("occupied", "presence_detected") if motion is True else ("unoccupied", "area_clear")
        if not isinstance(motion, bool) or (value.get("occupancy"), value.get("event")) != expected: return None
    return value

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


def _valid_sensor_telemetry(sample_message: dict | None) -> dict | None:
    """Return parsed telemetry only when it matches the lab sensor payload."""
    if not isinstance(sample_message, dict) or sample_message.get("topic") != SENSOR_TOPIC:
        return None

    payload = sample_message.get("payload")
    if not isinstance(payload, str):
        return None

    try:
        telemetry = json.loads(payload)
    except (json.JSONDecodeError, TypeError):
        return None

    if not isinstance(telemetry, dict):
        return None

    device_id = telemetry.get("device_id")
    temperature = telemetry.get("temperature")
    humidity = telemetry.get("humidity")
    status = telemetry.get("status")
    timestamp = telemetry.get("timestamp")

    if not isinstance(device_id, str) or not device_id.strip():
        return None
    if not _is_finite_number(temperature):
        return None
    if not _is_finite_number(humidity):
        return None
    if status != "online" or not isinstance(timestamp, str) or not timestamp.strip():
        return None

    try:
        datetime.fromisoformat(timestamp.strip().replace("Z", "+00:00"))
    except ValueError:
        return None

    return telemetry


def _is_finite_number(value) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _sensor_from_mqtt_results(mqtt_results: dict | None, network_results: dict | None = None,
                              device_endpoints=()) -> dict:
    """Build the sensor inventory row from the MQTT scanner's bounded capture."""
    sample_message = None
    checks = mqtt_results.get("checks", {}) if isinstance(mqtt_results, dict) else {}
    for subscription in checks.get("subscribe", []):
        if subscription.get("topic") == SENSOR_TOPIC and subscription.get("allowed"):
            sample_message = subscription.get("sample_message")
            break

    telemetry = _valid_sensor_telemetry(sample_message)
    available = telemetry is not None
    # The newer MQTT scanner result carries the dynamic broker endpoint. Older
    # telemetry fixtures omit it, so recover the association from Nmap evidence.
    broker_host = mqtt_results.get("host") if isinstance(mqtt_results, dict) else None
    broker_port = mqtt_results.get("port") if isinstance(mqtt_results, dict) else None
    if broker_host is None or broker_port is None:
        for port_info in (network_results or {}).get("open_ports", []):
            service = port_info.get("service", {})
            if port_info.get("port") == 1883 or "mqtt" in (service.get("name") or "").lower():
                broker_host = broker_host or port_info.get("target") or (network_results or {}).get("target")
                broker_port = broker_port or port_info.get("port")
                break
    associated_device = (
        f"MQTT Broker ({broker_host}:{broker_port})"
        if broker_host is not None and broker_port is not None
        else "MQTT Broker"
    )
    sensor_ip = None
    if available and isinstance(device_endpoints, (list, tuple)):
        matches = [item.get("ip_address") for item in device_endpoints
                   if isinstance(item, dict) and item.get("device_id") == telemetry["device_id"].strip()
                   and isinstance(item.get("ip_address"), str)]
        if len(matches) == 1:
            sensor_ip = matches[0]
    return {
        "device_name": "Smart Sensor" if available else "Smart Sensor (not detected)",
        "device_type": "IoT Sensor",
        "device_id": telemetry["device_id"].strip() if available else None,
        "ip_address": sensor_ip,
        "port": None,
        "protocol": "MQTT",
        "service": "MQTT client",
        "product": None,
        "version": None,
        "status": "Available" if available else "Not detected",
        "associated_device": associated_device,
    }


def _thermostat_from_results(mqtt_results, device_endpoints=()):
    sample = None
    checks = mqtt_results.get("checks", {}) if isinstance(mqtt_results, dict) else {}
    for subscription in checks.get("subscribe", []):
        if subscription.get("topic") == THERMOSTAT_TOPIC and subscription.get("allowed"):
            sample = subscription.get("sample_message")
            break
    telemetry = None
    if isinstance(sample, dict) and sample.get("topic") == THERMOSTAT_TOPIC:
        try:
            candidate = json.loads(sample.get("payload", ""))
        except (json.JSONDecodeError, TypeError):
            candidate = None
        if (isinstance(candidate, dict) and candidate.get("device_id") == THERMOSTAT_DEVICE_ID
                and candidate.get("device_type") == "smart_thermostat"
                and _is_finite_number(candidate.get("temperature_c"))
                and _is_finite_number(candidate.get("humidity_percent"))
                and isinstance(candidate.get("timestamp"), str)):
            try:
                datetime.fromisoformat(candidate["timestamp"].replace("Z", "+00:00"))
                telemetry = candidate
            except ValueError:
                pass
    matches = [item.get("ip_address") for item in (device_endpoints or ())
               if isinstance(item, dict) and item.get("device_id") == THERMOSTAT_DEVICE_ID
               and isinstance(item.get("ip_address"), str)]
    detected = len(matches) == 1
    return {
        "device_name": "Smart Thermostat" if detected else "Smart Thermostat (not detected)",
        "device_type": "smart_thermostat",
        "device_id": THERMOSTAT_DEVICE_ID if detected else None,
        "ip_address": matches[0] if detected else None,
        "port": None,
        "protocol": "MQTT",
        "service": "MQTT client",
        "product": None,
        "version": None,
        "status": "Available" if detected else "Not detected",
        "associated_device": (f"MQTT Broker ({mqtt_results.get('host')}:{mqtt_results.get('port')})"
                              if isinstance(mqtt_results, dict) and mqtt_results.get("host") else "MQTT Broker"),
        "telemetry": telemetry,
    }


def identify_devices(
    network_results: dict,
    mqtt_results: dict | None = None,
    http_results: list[dict] | None = None,
    device_endpoints=(),
) -> dict:
    """Identify listening lab assets and the sensor from captured telemetry.

    ``mqtt_results`` is the existing MQTT scanner result. Reusing its sample
    avoids opening a second broker connection or publishing test telemetry.
    """
    http_device_ids = {
        result.get("target_name"): result.get("exposed_info", {}).get("device_id")
        for result in (http_results or [])
        if isinstance(result, dict) and isinstance(result.get("exposed_info"), dict)
    }

    inventory = []
    for port_info in network_results.get("open_ports", []):
        port = port_info["port"]
        service = port_info["service"]
        profile = DEVICE_PROFILES.get(port)
        host = port_info.get("target", network_results["target"])
        http = next((row for row in (http_results or [])
                     if row.get("base_url", "").startswith((f"http://{host}:{port}", f"https://{host}:{port}"))), None)
        exposed = http.get("exposed_info", {}) if isinstance(http, dict) else {}
        named = exposed.get("device_name")
        if named:
            profile = {"device_name": named, "device_type": named}
        inventory.append({
            "device_name": profile["device_name"] if profile else "Unknown Device",
            "device_type": profile["device_type"] if profile else "Unknown",
            "device_id": exposed.get("device_id") or (http_device_ids.get(profile["device_name"]) if profile else None),
            "ip_address": host,
            "port": port,
            "protocol": port_info["protocol"],
            "service": service["name"],
            "product": service.get("product"),
            "version": service.get("version"),
            "banner": service.get("extrainfo"),
            "http_metadata": exposed or None,
            "status": "Reachable",
        })

    inventory.append(_sensor_from_mqtt_results(mqtt_results, network_results, device_endpoints))
    # Docker identity labels are authoritative for an MQTT-only client, which
    # correctly has no listening TCP port. Telemetry is attached when collected.
    known_ids = {item.get("device_id") for item in (device_endpoints or ()) if isinstance(item, dict)}
    if THERMOSTAT_DEVICE_ID in known_ids or (isinstance(mqtt_results, dict) and any(
        item.get("topic") == THERMOSTAT_TOPIC
        for item in mqtt_results.get("checks", {}).get("subscribe", [])
    )):
        inventory.append(_thermostat_from_results(mqtt_results, device_endpoints))
    subscriptions = (mqtt_results or {}).get("checks", {}).get("subscribe", []) if isinstance(mqtt_results, dict) else []
    for device_id, (name, kind, topic) in NEW_DEVICES.items():
        sample = next((s.get("sample_message") for s in subscriptions if s.get("topic") == topic and s.get("allowed")), None)
        telemetry = _device_telemetry(device_id, sample)
        matches = [e.get("ip_address") for e in (device_endpoints or ()) if isinstance(e, dict) and e.get("device_id") == device_id and isinstance(e.get("ip_address"), str)]
        present = len(matches) == 1
        if present or telemetry:
            inventory.append({"device_name": name if present else name + " (not detected)", "device_type": kind, "device_id": device_id if present else None, "ip_address": matches[0] if present else None, "port": None, "protocol": "MQTT", "service": "MQTT client", "product": None, "version": None, "status": "Available" if present else "Not detected", "associated_device": f"MQTT Broker ({mqtt_results.get('host')}:{mqtt_results.get('port')})" if isinstance(mqtt_results, dict) and mqtt_results.get("host") else "MQTT Broker", "telemetry": telemetry})
    detected_devices = sum(device["status"] != "Not detected" for device in inventory)
    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "total_devices": len(inventory),
        "detected_devices": detected_devices,
        "devices": inventory,
    }


def print_inventory(inventory: dict) -> None:
    """Display the discovered IoT device inventory."""
    print("\n=== IoT DEVICE INVENTORY ===")
    print(f"Detected devices: {inventory['detected_devices']} of {inventory['total_devices']}")

    for device in inventory["devices"]:
        print(f"\nDevice: {device['device_name']}")
        print(f"Type: {device['device_type']}")
        print(f"Device ID: {device.get('device_id') or 'Unknown'}")
        print(f"IP Address: {device['ip_address']}")
        if device["port"] is None:
            print("Listening port: None (MQTT client)")
        else:
            print(f"Port: {device['port']}/{device['protocol']}")
        print(f"Service: {device['service']}")
        print(f"Product: {device['product'] or 'Unknown'}")
        print(f"Version: {device['version'] or 'Unknown'}")
        print(f"Status: {device['status']}")
        if device.get("associated_device"):
            print(f"Associated with: {device['associated_device']}")
