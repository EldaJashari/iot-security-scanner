"""Device availability across scans: online, offline and returned devices.

The scanner's inventory only lists what one scan observed. This module keeps a
record of every device ever seen in the same scan scope and decides, from the
evidence of the current scan, whether each one is online, offline or could not
be verified. Offline devices are never removed.

Rules that keep the result honest:

* A device is recognised by its device ID, not its IP address, because Docker
  can give a container a different IP after a restart.
* The Docker lab and the ordinary network are separate scopes. Scanning one
  never marks the devices of the other as offline.
* A device is reported offline only when the scan could really have seen it.
  Otherwise it is "Unknown" and its last confirmed state is kept.
"""

from __future__ import annotations

SCHEMA_VERSION = "1.0"

ONLINE = "Online"
OFFLINE = "Offline"
UNKNOWN = "Unknown"

NEW = "Newly discovered"
WENT_OFFLINE = "Went offline"
RETURNED = "Returned online"
UNCHANGED = "No change"
NOT_VERIFIED = "Not verified"
EVENTS = (NEW, WENT_OFFLINE, RETURNED)

LAB_SCOPE = "iot-lab"
LOCAL_SCOPE = "local"

_SENSOR_TOPIC = "iot/sensor/data"
_NOT_DETECTED_SUFFIX = " (not detected)"
_SEEN_STATUSES = ("Reachable", "Available")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _evidence(report: dict) -> dict:
    return _dict(_dict(report).get("evidence"))


def scan_scope(report: dict) -> str:
    """Return which environment a report scanned. The lab scan targets a subnet."""
    target = _dict(_evidence(report).get("network")).get("target")
    return LAB_SCOPE if isinstance(target, str) and "/" in target else LOCAL_SCOPE


def lab_endpoints(report_or_evidence: dict) -> dict[str, str] | None:
    """Return {device_id: ip} from Docker metadata, or None if not recorded."""
    evidence = report_or_evidence.get("evidence", report_or_evidence)
    endpoints = _dict(evidence).get("lab_endpoints")
    if not isinstance(endpoints, list):
        return None
    return {item["device_id"]: item.get("ip_address") for item in endpoints
            if isinstance(item, dict) and isinstance(item.get("device_id"), str)}


def _network_complete(report: dict) -> bool:
    network = _dict(_evidence(report).get("network"))
    return isinstance(network.get("open_ports"), list) and isinstance(network.get("summary"), dict)


def _sensor_topic_observed(report: dict) -> bool:
    mqtt = _dict(_evidence(report).get("mqtt"))
    return mqtt.get("reachable") is True and any(
        isinstance(item, dict) and item.get("topic") == _SENSOR_TOPIC and item.get("allowed") is True
        for item in _list(_dict(mqtt.get("checks")).get("subscribe"))
    )


# --------------------------------------------------------------------------
# What did this scan see?
# --------------------------------------------------------------------------

def _clean_name(row: dict) -> str:
    return str(row.get("device_name") or "").removesuffix(_NOT_DETECTED_SUFFIX)


def _device_key(device_id, name, device_type, ip_address) -> str:
    if device_id:
        return f"id:{device_id}"
    if name and device_type not in (None, "Unknown"):
        return f"name:{name.lower()}"
    return f"host:{ip_address}"


def observe_devices(report: dict) -> dict[str, dict]:
    """Return the devices this scan proved to be present, keyed by identity."""
    endpoints = lab_endpoints(report) or {}
    id_by_ip = {ip: device_id for device_id, ip in endpoints.items() if ip}
    seen: dict[str, dict] = {}
    for row in _list(_dict(report.get("inventory")).get("devices")):
        if not isinstance(row, dict):
            continue
        telemetry = _dict(row.get("telemetry"))
        if row.get("status") not in _SEEN_STATUSES and not telemetry:
            continue
        ip_address = row.get("ip_address")
        device_id = row.get("device_id") or telemetry.get("device_id") or id_by_ip.get(ip_address)
        name, device_type = _clean_name(row), row.get("device_type")
        key = _device_key(device_id, name, device_type, ip_address)
        if row.get("port") is not None:
            reason = f"Port {row['port']}/{row.get('protocol') or 'tcp'} answered."
        elif telemetry or device_type == "IoT Sensor":
            reason = "MQTT telemetry was received during the scan."
        else:
            reason = "Connected to the lab network; no telemetry was captured in this scan."
        if key in seen:  # The same device on another port.
            if row.get("port") is not None and row["port"] not in seen[key]["ports"]:
                seen[key]["ports"].append(row["port"])
                seen[key]["reason"] += " " + reason
            continue
        seen[key] = {
            "device_name": name or str(device_id or "Unknown Device"),
            "device_type": device_type,
            "device_id": device_id,
            "ip_address": ip_address,
            "ports": [row["port"]] if row.get("port") is not None else [],
            "service": row.get("service"),
            "reason": reason,
        }
    # A running container is present even if its service or telemetry was silent.
    for device_id, ip_address in endpoints.items():
        seen.setdefault(f"id:{device_id}", {
            "device_name": None, "device_type": None, "device_id": device_id,
            "ip_address": ip_address, "ports": None, "service": None,
            "reason": "Container is connected to the lab network, but its service did not answer.",
        })
    return seen


def _can_judge_absence(record: dict, report: dict) -> bool:
    """True if this scan would have seen the device had it been running."""
    if not _network_complete(report):
        return False
    if record.get("ports"):
        return True
    if lab_endpoints(report) is not None:
        return True
    return record.get("device_type") == "IoT Sensor" and _sensor_topic_observed(report)


# --------------------------------------------------------------------------
# Combine with what earlier scans knew
# --------------------------------------------------------------------------

def _match_previous(key: str, device: dict, previous: dict[str, dict], seen_keys) -> str | None:
    """Find the earlier record of a device, also when only one side has an ID."""
    if key in previous:
        return key
    candidates = []
    for old_key, old in previous.items():
        if old_key in seen_keys or (old.get("device_id") and device.get("device_id")):
            continue
        same_name = (device.get("device_name") and old.get("device_name") == device["device_name"]
                     and device.get("device_type") not in (None, "Unknown"))
        same_endpoint = (bool(device.get("ports")) and old.get("ip_address") == device.get("ip_address")
                         and bool(set(device["ports"]) & set(old.get("ports") or [])))
        if same_name or same_endpoint:
            candidates.append(old_key)
    return candidates[0] if len(candidates) == 1 else None


def update_records(previous: dict[str, dict], report: dict) -> dict[str, dict]:
    """Apply one scan to the known devices and return the updated records."""
    timestamp = report.get("report_generated_at")
    seen = observe_devices(report)
    records: dict[str, dict] = {}
    matched = set()

    for key, device in seen.items():
        old_key = _match_previous(key, device, previous, seen)
        old = previous.get(old_key) if old_key else None
        if old_key:
            matched.add(old_key)
        merged = {field: value if value is not None else _dict(old).get(field)
                  for field, value in device.items()}
        merged["device_name"] = merged["device_name"] or device["device_id"]
        merged["ports"] = merged["ports"] or []
        if old is None:
            change = NEW
        elif old.get("last_confirmed") == OFFLINE:
            change = RETURNED
        else:
            change = UNCHANGED
        old_ip, new_ip = _dict(old).get("ip_address"), merged["ip_address"]
        # Keep an existing ID-based identity when this scan could not read the ID.
        final_key = old_key if old_key and old_key.startswith("id:") else key
        records[final_key] = {
            "key": final_key, **merged,
            "availability": ONLINE,
            "change": change,
            "first_seen": _dict(old).get("first_seen") or timestamp,
            "last_seen": timestamp,
            "offline_since": None,
            "was_offline_since": old.get("offline_since") if change == RETURNED else None,
            "previous_ip_address": old_ip if old_ip and new_ip and old_ip != new_ip else None,
            "last_confirmed": ONLINE,
        }

    for key, old in previous.items():
        if key in matched:
            continue
        record = dict(old, was_offline_since=None, previous_ip_address=None)
        if _can_judge_absence(old, report):
            went_offline = old.get("last_confirmed") != OFFLINE
            record.update({
                "availability": OFFLINE,
                "change": WENT_OFFLINE if went_offline else UNCHANGED,
                "offline_since": timestamp if went_offline else old.get("offline_since"),
                "last_confirmed": OFFLINE,
                "reason": "Not found in this scan, although the network check completed.",
            })
        else:
            record.update({
                "availability": UNKNOWN,
                "change": NOT_VERIFIED,
                "reason": "This scan could not check the device "
                          f"(last confirmed state: {old.get('last_confirmed')}).",
            })
        records[key] = record
    return records


def _stored_records(report: dict) -> dict[str, dict] | None:
    section = _dict(report.get("availability"))
    if not isinstance(section.get("devices"), list):
        return None
    return {item["key"]: item for item in section["devices"]
            if isinstance(item, dict) and isinstance(item.get("key"), str)}


def build_availability(report: dict, history: list[dict]) -> dict:
    """Build the ``availability`` section.

    ``history`` holds earlier reports, oldest first. Reports written before this
    feature existed are replayed, so their devices are known from the start.
    """
    scope = scan_scope(report)
    earlier = [item for item in history if scan_scope(item) == scope]
    records: dict[str, dict] = {}
    start = 0
    for index in range(len(earlier) - 1, -1, -1):
        stored = _stored_records(earlier[index])
        if stored is not None:
            records, start = stored, index + 1
            break
    for item in earlier[start:]:
        records = update_records(records, item)
    records = update_records(records, report)

    order = {OFFLINE: 0, UNKNOWN: 1, ONLINE: 2}
    devices = sorted(records.values(),
                     key=lambda item: (order[item["availability"]], str(item["device_name"])))

    def count(field, value):
        return sum(1 for item in devices if item[field] == value)

    return {
        "schema_version": SCHEMA_VERSION,
        "scope": scope,
        "compared_to_scan_id": earlier[-1].get("scan_id") if earlier else None,
        "summary": {
            "known_devices": len(devices),
            "online": count("availability", ONLINE),
            "offline": count("availability", OFFLINE),
            "unknown": count("availability", UNKNOWN),
            "newly_discovered": count("change", NEW),
            "went_offline": count("change", WENT_OFFLINE),
            "returned_online": count("change", RETURNED),
        },
        "devices": devices,
    }


def attach_availability(report: dict, history: list[dict]) -> dict:
    """Add ``availability`` and keep offline devices listed in the inventory."""
    section = build_availability(report, history)
    report["availability"] = section
    if isinstance(report.get("inventory"), dict):
        report["inventory"]["offline_devices"] = [
            {field: item.get(field) for field in
             ("device_name", "device_type", "device_id", "ip_address", "ports", "service",
              "last_seen", "offline_since")}
            for item in section["devices"] if item["availability"] == OFFLINE
        ]
    return section


def availability_events(reports: list[dict]) -> list[dict]:
    """List device changes from saved reports, newest report first as given."""
    events = []
    for report in reports:
        section = _dict(report.get("availability"))
        for item in _list(section.get("devices")):
            if not isinstance(item, dict) or item.get("change") not in EVENTS:
                continue
            events.append({
                "timestamp": report.get("report_generated_at"),
                "scan_id": report.get("scan_id"),
                "scope": section.get("scope"),
                "device_name": item.get("device_name"),
                "device_id": item.get("device_id"),
                "event": item["change"],
                "ip_address": item.get("ip_address"),
                "previous_ip_address": item.get("previous_ip_address"),
                "was_offline_since": item.get("was_offline_since"),
            })
    return events


def print_summary(section: dict) -> None:
    summary = _dict(section.get("summary"))
    print("\n=== DEVICE AVAILABILITY ===")
    print(f"Online: {summary.get('online', 0)} | Offline: {summary.get('offline', 0)} | "
          f"Unknown: {summary.get('unknown', 0)}")
    for item in _list(section.get("devices")):
        if item["change"] != UNCHANGED or item["availability"] != ONLINE:
            print(f"  {item['device_name']}: {item['availability']} ({item['change']})")
