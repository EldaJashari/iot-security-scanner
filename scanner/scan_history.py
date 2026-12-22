"""JSON scan history and conservative scan-to-scan change detection."""

import json
import re
from pathlib import Path

from scanner import device_availability
from scanner import network_topology
from scanner.time_utils import timestamp_sort_key

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_HISTORY_DIR = ROOT / "reports" / "history"
_SAFE_SCAN_ID = re.compile(r"^[A-Za-z0-9_-]+$")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _mqtt_checks(evidence: dict) -> dict:
    mqtt = _dict(_dict(evidence).get("mqtt"))
    return _dict(mqtt.get("checks"))


def _network_complete(evidence: dict) -> bool:
    network = _dict(_dict(evidence).get("network"))
    return isinstance(network.get("open_ports"), list) and isinstance(network.get("summary"), dict)


def _sensor_check_complete(evidence: dict) -> bool:
    mqtt = _dict(_dict(evidence).get("mqtt"))
    if mqtt.get("reachable") is not True:
        return False
    for item in _list(_mqtt_checks(evidence).get("subscribe")):
        if (isinstance(item, dict) and item.get("topic") == "iot/sensor/data"
                and item.get("allowed") is True and isinstance(item.get("messages_received"), int)):
            return True
    return False


def _http_endpoint_complete(finding: dict, evidence: dict) -> bool:
    target = finding.get("target")
    endpoint = finding.get("endpoint")
    if not target or not endpoint:
        return False
    for device in _list(_dict(evidence).get("http")):
        if not isinstance(device, dict) or device.get("target_name") != target:
            continue
        return any(
            isinstance(result, dict)
            and result.get("path") == endpoint
            and result.get("reachable") is True
            for result in _list(device.get("endpoints"))
        )
    return False


def _mqtt_check_complete(finding: dict, evidence: dict) -> bool:
    mqtt = _dict(_dict(evidence).get("mqtt"))
    if mqtt.get("reachable") is not True:
        return False
    checks = _mqtt_checks(evidence)
    finding_type = finding.get("type", "")
    if finding_type == "mqtt_anonymous_connection":
        return isinstance(checks.get("anonymous_connection", {}).get("allowed"), bool) if isinstance(checks.get("anonymous_connection"), dict) else False
    if finding_type == "mqtt_anonymous_subscribe":
        return any(
            isinstance(item, dict) and item.get("topic") == finding.get("topic")
            and isinstance(item.get("allowed"), bool)
            for item in _list(checks.get("subscribe"))
        )
    if finding_type == "mqtt_anonymous_publish":
        return any(
            isinstance(item, dict) and item.get("topic") == finding.get("topic")
            and isinstance(item.get("allowed"), bool)
            for item in _list(checks.get("publish"))
        )
    check_name = {
        "mqtt_wildcard_subscribe": "wildcard_subscribe",
        "mqtt_sys_info_disclosure": "sys_topic",
    }.get(finding_type)
    if check_name:
        return isinstance(checks.get(check_name), dict) and isinstance(checks[check_name].get("allowed"), bool)
    if finding_type == "mqtt_no_tls":
        connection = checks.get("anonymous_connection")
        tls = checks.get("tls_port")
        return (isinstance(connection, dict) and connection.get("reason_code") is not None
                and isinstance(tls, dict) and isinstance(tls.get("open"), bool))
    return False


def _finding_check_complete(finding: dict, evidence: dict) -> bool:
    if str(finding.get("type", "")).startswith("mqtt_"):
        return _mqtt_check_complete(finding, evidence)
    return _http_endpoint_complete(finding, evidence)


def _device_key(device: dict) -> str:
    name = str(device.get("device_name") or "").removesuffix(" (not detected)")
    device_type = device.get("device_type")
    ip_address = device.get("ip_address")
    if device_type == "IoT Sensor":
        return f"sensor:{device.get('associated_device') or ip_address}"
    if not name and device.get("device_id"):
        name = str(device["device_id"])
    key = f"{device_type}:{name}:{ip_address}"
    if device_type in (None, "Unknown"):
        key += f":{device.get('port')}"
    return key


def _device_detected(device: dict) -> bool:
    return device.get("status") not in (None, "Not detected", "Unavailable", "Unknown")


def _device_check_complete(device: dict, evidence: dict) -> bool:
    if device.get("device_type") == "IoT Sensor":
        return _sensor_check_complete(evidence)
    if device.get("port") is not None:
        return _network_complete(evidence)
    return False


def _missing_check_complete(device: dict, old_device: dict, evidence: dict) -> bool:
    """Decide whether a missing device is really gone.

    In the lab, Docker's list of connected devices settles it: a device that is
    still connected is not gone, and one that is absent from the list is.
    """
    endpoints = device_availability.lab_endpoints(evidence)
    device_id = old_device.get("device_id")
    if endpoints is not None and device_id:
        return device_id not in endpoints and _network_complete(evidence)
    return _device_check_complete(device, evidence)


def _align_moved_devices(current: dict, previous: dict) -> dict:
    """Reuse the previous key of a device whose IP address changed.

    Docker can assign a new address after a restart. A device is only matched
    when its ID, or its name and type, is unique among the unmatched devices.
    """
    def identities(device):
        name = str(device.get("device_name") or "").removesuffix(" (not detected)")
        found = []
        if device.get("device_id"):
            found.append(("id", device["device_id"]))
        if name and device.get("device_type") not in (None, "Unknown"):
            found.append(("name", device["device_type"], name))
        return found

    unmatched = {key: item for key, item in previous.items() if key not in current}
    aligned = {}
    for key, device in current.items():
        new_key = key
        if key not in previous:
            for identity in identities(device):
                old = [k for k, item in unmatched.items() if identity in identities(item)]
                same = [k for k, item in current.items() if k not in previous and identity in identities(item)]
                if len(old) == 1 and len(same) == 1:
                    new_key = old[0]
                    unmatched.pop(new_key)
                    break
        aligned[new_key] = device
    return aligned


def compare_reports(current: dict, previous: dict | None = None) -> dict:
    """Compare reports without interpreting unavailable scanner data as a fix."""
    changes = {
        "first_scan": previous is None,
        "compared_to_scan_id": previous.get("scan_id") if previous else None,
        "findings": {"new": [], "resolved": [], "persistent": [], "unknown": []},
        "inventory": {
            "newly_detected": [],
            "no_longer_detected": [],
            "changed": [],
            "unknown": [],
        },
    }
    current_findings = {
        item.get("finding_id"): item
        for item in _list(current.get("findings"))
        if isinstance(item, dict) and item.get("finding_id")
    }
    previous_findings = {
        item.get("finding_id"): item
        for item in _list(_dict(previous).get("findings"))
        if isinstance(item, dict) and item.get("finding_id")
    }

    for finding_id, finding in current_findings.items():
        (changes["findings"]["persistent"] if finding_id in previous_findings
         else changes["findings"]["new"]).append(finding)
    if previous is not None:
        current_evidence = _dict(current.get("evidence"))
        for finding_id, finding in previous_findings.items():
            if finding_id in current_findings:
                continue
            if _finding_check_complete(finding, current_evidence):
                changes["findings"]["resolved"].append(finding)
            else:
                changes["findings"]["unknown"].append({
                    "finding_id": finding_id,
                    "finding": finding,
                    "reason": "Relevant scanner did not provide a complete result.",
                })

    current_inventory = _dict(current.get("inventory"))
    previous_inventory = _dict(_dict(previous).get("inventory"))
    current_devices = {
        _device_key(item): item for item in _list(current_inventory.get("devices"))
        if isinstance(item, dict)
    }
    previous_devices = {
        _device_key(item): item for item in _list(previous_inventory.get("devices"))
        if isinstance(item, dict)
    }
    current_evidence = _dict(current.get("evidence"))
    current_devices = _align_moved_devices(current_devices, previous_devices)

    for key, device in current_devices.items():
        old_device = previous_devices.get(key)
        if old_device is None:
            if _device_detected(device):
                changes["inventory"]["newly_detected"].append(device)
            continue
        was_detected = _device_detected(old_device)
        is_detected = _device_detected(device)
        complete = _device_check_complete(device, current_evidence)
        if was_detected and not is_detected:
            if _missing_check_complete(device, old_device, current_evidence):
                changes["inventory"]["no_longer_detected"].append({
                    "device": device,
                    "previous_status": old_device.get("status"),
                    "current_status": device.get("status"),
                })
            else:
                changes["inventory"]["unknown"].append({
                    "device": device,
                    "reason": "Relevant scanner did not provide a complete result.",
                })
            continue
        if not was_detected and is_detected:
            changes["inventory"]["newly_detected"].append(device)
            continue
        if was_detected and is_detected:
            if not complete:
                continue
            differences = {
                field: {"previous": old_device.get(field), "current": device.get(field)}
                for field in ("status", "ip_address", "port", "service")
                if old_device.get(field) != device.get(field)
                and not (field == "ip_address" and None in (old_device.get(field), device.get(field)))
            }
            if differences:
                changes["inventory"]["changed"].append({"device": device, "changes": differences})

    for key, old_device in previous_devices.items():
        if key in current_devices or not _device_detected(old_device):
            continue
        if _missing_check_complete(old_device, old_device, current_evidence):
            changes["inventory"]["no_longer_detected"].append({
                "device": old_device,
                "previous_status": old_device.get("status"),
                "current_status": "Not detected",
            })
        else:
            changes["inventory"]["unknown"].append({
                "device": old_device,
                "reason": "Relevant scanner did not provide a complete result.",
            })
    return changes


def _valid_report(report) -> bool:
    return (isinstance(report, dict) and isinstance(report.get("scan_id"), str)
            and bool(report.get("scan_id")) and isinstance(report.get("findings"), list))


def _load_history(path: Path) -> dict | None:
    try:
        with path.open(encoding="utf-8") as handle:
            report = json.load(handle)
        return report if _valid_report(report) else None
    except (OSError, json.JSONDecodeError):
        return None


def _earlier_reports(history_dir: Path, current_scan_id: str) -> list[dict]:
    """Return all other valid history reports, oldest first."""
    reports = []
    for path in history_dir.glob("*.json"):
        report = _load_history(path)
        if report and report.get("scan_id") != current_scan_id:
            reports.append(report)
    reports.sort(key=lambda item: timestamp_sort_key(item.get("report_generated_at")))
    return reports


def _previous_report(history_dir: Path, current_scan_id: str, scope: str | None = None) -> dict | None:
    """Return the latest earlier report, optionally from the same scan scope."""
    reports = [item for item in _earlier_reports(history_dir, current_scan_id)
               if scope is None or device_availability.scan_scope(item) == scope]
    return reports[-1] if reports else None


def record_scan(report: dict, history_dir: Path | str | None = None) -> dict:
    """Attach changes and save one JSON history entry for this scan ID.

    A repeated scan ID is idempotent: its existing history entry is returned
    and no second history file is written.
    """
    if not _valid_report(report) or not _SAFE_SCAN_ID.fullmatch(report["scan_id"]):
        raise ValueError("A report with a safe, non-empty scan_id and findings list is required.")

    directory = Path(history_dir) if history_dir is not None else DEFAULT_HISTORY_DIR
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{report['scan_id']}.json"
    existing = _load_history(path)
    if existing is not None:
        report["change_detection"] = existing.get("change_detection", compare_reports(existing))
        for section in ("availability", "topology"):
            if section in existing:
                report[section] = existing[section]
        return report

    # Lab scans are compared with lab scans, ordinary scans with ordinary scans.
    previous = _previous_report(directory, report["scan_id"], device_availability.scan_scope(report))
    report["change_detection"] = compare_reports(report, previous)
    device_availability.attach_availability(report, _earlier_reports(directory, report["scan_id"]))
    report["topology"] = network_topology.build_topology(report)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
    return report
