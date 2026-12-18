"""Evaluate the local IoT lab against a small security baseline.

This module consumes existing HTTP and MQTT scan results; it performs no
network operations of its own.
"""

from scanner.http_scanner import SECURITY_HEADERS

PASS = "PASS"
FAIL = "FAIL"
UNKNOWN = "UNKNOWN"

HTTP_SENSITIVE_ENDPOINTS = {
    "IoT Camera": ("/config", "/snapshot"),
    "IoT Gateway": ("/config", "/devices"),
}

RECOMMENDATIONS = {
    "mqtt_anonymous_access": "Disable anonymous MQTT access and require credentials with topic ACLs.",
    "mqtt_tls": "Configure and verify an MQTT TLS listener on port 8883.",
    "http_authentication": "Require authentication and authorization for sensitive HTTP endpoints.",
    "http_security_headers": "Add X-Content-Type-Options, Cache-Control, and Content-Security-Policy headers.",
}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _check(check_id, category, description, status, affected_device, evidence, recommendation):
    return {
        "check_id": check_id,
        "category": category,
        "description": description,
        "status": status,
        "affected_device": affected_device,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _mqtt_checks(mqtt_results):
    return _dict(_dict(mqtt_results).get("checks"))


def _anonymous_access_check(mqtt_results):
    mqtt = _dict(mqtt_results)
    check = _dict(_mqtt_checks(mqtt).get("anonymous_connection"))
    reason = check.get("reason_code")
    if mqtt.get("reachable") is not True or not check:
        status = UNKNOWN
    elif check.get("allowed") is True:
        status = FAIL
    elif check.get("allowed") is False and reason not in (None, "") and not check.get("error"):
        status = PASS
    else:
        status = UNKNOWN
    return _check(
        "mqtt_anonymous_access", "MQTT Authentication",
        "The broker must reject connections without credentials.", status,
        "MQTT Broker", check,
        RECOMMENDATIONS["mqtt_anonymous_access"],
    )


def _mqtt_tls_check(mqtt_results):
    mqtt = _dict(mqtt_results)
    checks = _mqtt_checks(mqtt)
    tls = checks.get("tls_port")
    connection = _dict(checks.get("anonymous_connection"))
    if mqtt.get("reachable") is not True or not isinstance(tls, dict) or not isinstance(tls.get("open"), bool):
        status = UNKNOWN
    elif tls["open"] is False and connection.get("reason_code") not in (None, ""):
        status = FAIL
    elif tls["open"] is True and tls.get("tls_confirmed") is True:
        status = PASS
    else:
        status = UNKNOWN
    evidence = {"tls_port": tls, "broker_connection": connection}
    return _check(
        "mqtt_tls", "MQTT Transport Security",
        "The broker must provide a TLS listener on its configured TLS port.", status,
        "MQTT Broker", evidence, RECOMMENDATIONS["mqtt_tls"],
    )


def _http_results_by_device(http_results):
    return {
        item.get("target_name"): item
        for item in _list(http_results)
        if isinstance(item, dict) and isinstance(item.get("target_name"), str)
    }


def _http_auth_check(device_name, endpoint, scan_result):
    endpoint_result = next((
        item for item in _list(_dict(scan_result).get("endpoints"))
        if isinstance(item, dict) and item.get("path") == endpoint
    ), None)
    evidence = endpoint_result if endpoint_result is not None else {"path": endpoint, "result": "not collected"}
    if not isinstance(endpoint_result, dict) or endpoint_result.get("reachable") is not True:
        status = UNKNOWN
    elif endpoint_result.get("unauthenticated_access") is True:
        status = FAIL
    elif endpoint_result.get("status_code") in (401, 403):
        status = PASS
    else:
        # A 404, redirect, server error, or missing auth signal does not prove authentication.
        status = UNKNOWN
    endpoint_label = endpoint.lstrip("/").replace("/", "_") or "root"
    return _check(
        f"http_auth_{device_name.lower().replace(' ', '_')}_{endpoint_label}",
        "HTTP Authentication",
        f"{endpoint} must not be accessible without authentication.", status,
        device_name, evidence, RECOMMENDATIONS["http_authentication"],
    )


def _http_headers_check(device_name, scan_result):
    endpoint_results = [
        item for item in _list(_dict(scan_result).get("endpoints"))
        if isinstance(item, dict)
    ]
    missing = []
    complete = bool(endpoint_results)
    evidence = []
    for item in endpoint_results:
        entry = {
            "path": item.get("path"),
            "reachable": item.get("reachable"),
            "present_security_headers": item.get("present_security_headers"),
            "missing_security_headers": item.get("missing_security_headers"),
        }
        evidence.append(entry)
        if item.get("reachable") is not True:
            complete = False
            continue
        if item.get("error") and isinstance(item.get("status_code"), int) and item["status_code"] >= 400:
            # The HTTP scanner currently does not extract headers on HTTPError responses.
            complete = False
            continue
        if not isinstance(item.get("missing_security_headers"), list) or not isinstance(item.get("present_security_headers"), dict):
            complete = False
            continue
        missing.extend(
            {"path": item.get("path"), "header": header}
            for header in SECURITY_HEADERS
            if header in item["missing_security_headers"]
        )
        if any(header not in item["present_security_headers"] for header in SECURITY_HEADERS):
            complete = False

    if missing:
        status = FAIL
    elif complete:
        status = PASS
    else:
        status = UNKNOWN
    return _check(
        f"http_security_headers_{device_name.lower().replace(' ', '_')}",
        "HTTP Security Headers",
        "All scanned HTTP responses must include the expected security headers.", status,
        device_name, {"responses": evidence, "missing": missing, "expected": SECURITY_HEADERS},
        RECOMMENDATIONS["http_security_headers"],
    )


def evaluate_baseline(http_results=None, mqtt_results=None) -> dict:
    """Evaluate baseline requirements using the supplied scanner evidence."""
    checks = [_anonymous_access_check(mqtt_results), _mqtt_tls_check(mqtt_results)]
    results_by_device = _http_results_by_device(http_results)
    device_names = list(HTTP_SENSITIVE_ENDPOINTS)
    device_names.extend(name for name in results_by_device if name not in HTTP_SENSITIVE_ENDPOINTS)

    for device_name in device_names:
        scan_result = results_by_device.get(device_name)
        configured_sensitive = HTTP_SENSITIVE_ENDPOINTS.get(device_name)
        if configured_sensitive is None:
            configured_sensitive = tuple(
                item.get("path") for item in _list(_dict(scan_result).get("endpoints"))
                if isinstance(item, dict) and item.get("path") in ("/config", "/snapshot", "/devices")
            )
        for endpoint in configured_sensitive:
            checks.append(_http_auth_check(device_name, endpoint, scan_result))
        checks.append(_http_headers_check(device_name, scan_result))

    summary = {status: sum(check["status"] == status for check in checks) for status in (PASS, FAIL, UNKNOWN)}
    return {"summary": summary, "checks": checks}


def print_baseline(baseline: dict) -> None:
    """Print a concise baseline status summary and its individual checks."""
    summary = _dict(baseline).get("summary", {})
    print("\n=== SECURITY BASELINE ===")
    print(f"PASS: {summary.get(PASS, 0)}  FAIL: {summary.get(FAIL, 0)}  UNKNOWN: {summary.get(UNKNOWN, 0)}")
    for check in _list(_dict(baseline).get("checks")):
        print(f"[{check['status']}] {check['affected_device']}: {check['description']}")
