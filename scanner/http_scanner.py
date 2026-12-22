import json
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

SECURITY_HEADERS = [
    "X-Content-Type-Options",
    "Cache-Control",
    "Content-Security-Policy",
]

REDIRECT_CODES = {301, 302, 303, 307, 308}
SENSITIVE_ENDPOINTS = ("/config", "/snapshot", "/devices")

DEFAULT_TARGETS = [
    {
        "name": "IoT Camera",
        "base_url": "http://127.0.0.1:8080",
        "endpoints": ["/", "/status", "/config", "/snapshot"],
    },
    {
        "name": "IoT Gateway",
        "base_url": "http://127.0.0.1:8081",
        "endpoints": ["/", "/status", "/devices", "/config"],
    },
]


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirectHandler())


def _classify_auth_status(status_code: int | None, redirect_location: str | None = None) -> str:
    if status_code is None:
        return "unreachable"
    if status_code in REDIRECT_CODES:
        loc = (redirect_location or "").lower()
        if any(k in loc for k in ("login", "auth", "signin", "sso")):
            return "redirect_to_login"
        return "redirect"
    if status_code in (401, 403):
        return "authentication_required"
    if status_code == 200:
        return "unauthenticated_open"
    return f"http_{status_code}"


def _parse_server_product(server_header: str | None) -> tuple[str | None, str | None]:
    if not server_header:
        return None, None
    match = re.match(r"^([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)", server_header.strip())
    if match:
        return match.group(1), match.group(2)
    return server_header.strip(), None


def fetch_endpoint(base_url: str, path: str, timeout: float = 2.0) -> dict:
    url = f"{base_url.rstrip('/')}{path}"
    req = Request(url, headers={"User-Agent": "IoT-HTTP-Scanner/0.4"}, method="GET")
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
            status_code = resp.getcode()
            headers = {k: v for k, v in resp.headers.items()}
            location = headers.get("Location")
            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed_body = json.loads(raw_body)
            except json.JSONDecodeError:
                parsed_body = {"raw_text_preview": raw_body[:120]}
            present_headers = {h: headers[h] for h in SECURITY_HEADERS if h in headers}
            missing_headers = [h for h in SECURITY_HEADERS if h not in headers]
            auth_status = _classify_auth_status(status_code, location)
            return {
                "path": path,
                "url": url,
                "reachable": True,
                "status_code": status_code,
                "auth_status": auth_status,
                "is_redirect": status_code in REDIRECT_CODES,
                "redirect_location": location,
                "unauthenticated_access": status_code == 200,
                "server_header": headers.get("Server"),
                "present_security_headers": present_headers,
                "missing_security_headers": missing_headers,
                "data": parsed_body,
            }
    except HTTPError as exc:
        headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
        location = headers.get("Location")
        is_redirect = exc.code in REDIRECT_CODES
        auth_status = _classify_auth_status(exc.code, location)
        present_headers = {h: headers[h] for h in SECURITY_HEADERS if h in headers}
        missing_headers = [h for h in SECURITY_HEADERS if h not in headers]
        return {
            "path": path,
            "url": url,
            "reachable": True,
            "status_code": exc.code,
            "auth_status": auth_status,
            "is_redirect": is_redirect,
            "redirect_location": location,
            "unauthenticated_access": exc.code == 200,
            "server_header": headers.get("Server"),
            "present_security_headers": present_headers,
            "missing_security_headers": missing_headers if not is_redirect else [],
            "data": None,
            "error": f"HTTP {exc.code}",
        }
    except URLError as exc:
        return {
            "path": path,
            "url": url,
            "reachable": False,
            "status_code": None,
            "auth_status": "unreachable",
            "is_redirect": False,
            "redirect_location": None,
            "unauthenticated_access": False,
            "server_header": None,
            "present_security_headers": {},
            "missing_security_headers": SECURITY_HEADERS.copy(),
            "data": None,
            "error": str(exc.reason),
        }


def extract_exposed_info(endpoint_results: list[dict]) -> dict:
    exposed = {
        "device_id": None,
        "device_name": None,
        "firmware_version": None,
        "mqtt_broker": None,
        "mqtt_port": None,
        "server_versions": [],
        "open_endpoints": [],
        "redirect_endpoints": [],
    }
    for item in endpoint_results:
        path = item.get("path")
        if item.get("unauthenticated_access") and path not in exposed["open_endpoints"]:
            exposed["open_endpoints"].append(path)
        if item.get("is_redirect"):
            exposed["redirect_endpoints"].append({
                "path": path,
                "status_code": item.get("status_code"),
                "location": item.get("redirect_location"),
                "auth_status": item.get("auth_status"),
            })
        srv = item.get("server_header")
        if srv and srv not in exposed["server_versions"]:
            exposed["server_versions"].append(srv)
        payload = item.get("data")
        if isinstance(payload, dict):
            for key in ("device_id", "device_name", "firmware_version", "mqtt_broker", "mqtt_port"):
                if key in payload and payload[key] is not None and exposed[key] is None:
                    exposed[key] = payload[key]
    return exposed


def build_fingerprint_evidence(base_url: str, endpoint_results: list[dict], exposed_info: dict) -> dict:
    parsed_host = urlparse(base_url).hostname
    primary_server = exposed_info["server_versions"][0] if exposed_info.get("server_versions") else None
    product, version = _parse_server_product(primary_server)
    statuses = {r.get("auth_status") for r in endpoint_results if r.get("reachable")}
    if not statuses:
        auth_required = None
    elif statuses == {"authentication_required"}:
        auth_required = True
    elif "unauthenticated_open" in statuses:
        auth_required = False
    else:
        auth_required = "partial"
    if not primary_server:
        classification = "unknown"
        confidence = "none"
    elif product and version:
        classification = "identified"
        confidence = "medium"
    else:
        classification = "partial"
        confidence = "low"

    return {
        "host": parsed_host,
        "server_header": primary_server,
        "product": product,
        "version": version,
        "classification": classification,
        "match_confidence": confidence,
        "auth_required": auth_required,
        "open_endpoints": exposed_info.get("open_endpoints", []),
    }


def build_findings(endpoint_results: list[dict]) -> list[dict]:
    findings = []
    seen_keys = set()

    def _add(finding: dict, dedup_key: tuple) -> None:
        if dedup_key in seen_keys:
            return
        seen_keys.add(dedup_key)
        findings.append(finding)

    for r in endpoint_results:
        if not isinstance(r, dict):
            continue
        path = r.get("path")
        status_code = r.get("status_code")
        auth_status = r.get("auth_status") or _classify_auth_status(status_code, r.get("redirect_location"))
        evidence = {
            "url": r.get("url"),
            "status_code": status_code,
            "auth_status": auth_status,
            "server_header": r.get("server_header"),
        }
        if r.get("is_redirect"):
            loc = r.get("redirect_location")
            evidence["location"] = loc
            _add({
                "severity": "INFO",
                "type": "http_redirect_detected",
                "endpoint": path,
                "description": f"Endpoint {path} returned HTTP {status_code} redirect.",
                "detail": f"Endpoint {path} redirected to {loc or 'unknown location'}.",
                "evidence": evidence,
            }, ("http_redirect_detected", path, status_code, loc))
            continue

        if r.get("unauthenticated_access") and path in SENSITIVE_ENDPOINTS:
            _add({
                "severity": "HIGH" if path == "/config" else "MEDIUM",
                "type": "unauthenticated_sensitive_endpoint",
                "endpoint": path,
                "description": f"Sensitive endpoint {path} is accessible without authentication.",
                "detail": f"Endpoint {path} returned HTTP 200 without authentication.",
                "evidence": evidence,
            }, ("unauthenticated_sensitive_endpoint", path, status_code))

        missing = r.get("missing_security_headers") or []
        if r.get("reachable") and missing:
            missing_tuple = tuple(sorted(missing))
            ev_headers = dict(evidence)
            ev_headers["missing_security_headers"] = list(missing_tuple)
            _add({
                "severity": "LOW",
                "type": "missing_security_headers",
                "endpoint": path,
                "missing": list(missing_tuple),
                "description": f"Endpoint {path} is missing recommended HTTP security headers.",
                "evidence": ev_headers,
            }, ("missing_security_headers", path, missing_tuple))

    return findings


def scan_http_target(name: str, base_url: str, endpoints: list[str], timeout: float = 2.0) -> dict:
    results = [fetch_endpoint(base_url, ep, timeout=timeout) for ep in endpoints]
    any_reachable = any(r["reachable"] for r in results)
    exposed_info = extract_exposed_info(results)
    findings = build_findings(results)
    fingerprint_evidence = build_fingerprint_evidence(base_url, results, exposed_info)
    return {
        "target_name": name,
        "base_url": base_url,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "reachable": any_reachable,
        "exposed_info": exposed_info,
        "fingerprint_evidence": fingerprint_evidence,
        "findings": findings,
        "endpoints": results,
    }


def scan_all_devices(targets: list[dict] | None = None, timeout: float = 2.0) -> list[dict]:
    selected_targets = targets if targets is not None else DEFAULT_TARGETS
    return [
        scan_http_target(
            name=t["name"],
            base_url=t["base_url"],
            endpoints=t["endpoints"],
            timeout=timeout,
        )
        for t in selected_targets
    ]


def print_summary(scan_results: list[dict]) -> None:
    for dev in scan_results:
        print(f"=== {dev['target_name']} ({dev['base_url']}) ===")
        print(f"Reachable: {dev['reachable']}")
        print(f"Open endpoints (HTTP 200): {dev['exposed_info']['open_endpoints']}")
        exposed_clean = {k: v for k, v in dev["exposed_info"].items() if k not in ("open_endpoints", "redirect_endpoints") and v}
        print(f"Exposed info: {exposed_clean}")
        print(f"Findings count: {len(dev['findings'])}")
        for f in dev["findings"]:
            if f["type"] == "unauthenticated_sensitive_endpoint":
                print(f"  - [{f['severity']}] {f['endpoint']}: {f['detail']}")
            elif f["type"] == "http_redirect_detected":
                print(f"  - [{f['severity']}] {f['endpoint']}: {f['description']}")
        print()


if __name__ == "__main__":
    output = scan_all_devices()
    print_summary(output)
