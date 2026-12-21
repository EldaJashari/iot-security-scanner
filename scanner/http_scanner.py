import json
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

SECURITY_HEADERS = [
    "X-Content-Type-Options",
    "Cache-Control",
    "Content-Security-Policy",
]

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


def fetch_endpoint(base_url: str, path: str, timeout: float = 2.0) -> dict:
    url = f"{base_url.rstrip('/')}{path}"
    req = Request(url, headers={"User-Agent": "IoT-HTTP-Scanner/0.3"}, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            status_code = resp.getcode()
            headers = {k: v for k, v in resp.headers.items()}
            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed_body = json.loads(raw_body)
            except json.JSONDecodeError:
                parsed_body = {"raw_text_preview": raw_body[:120]}
            present_headers = {h: headers[h] for h in SECURITY_HEADERS if h in headers}
            missing_headers = [h for h in SECURITY_HEADERS if h not in headers]
            return {
                "path": path,
                "url": url,
                "reachable": True,
                "status_code": status_code,
                "unauthenticated_access": status_code == 200,
                "server_header": headers.get("Server"),
                "present_security_headers": present_headers,
                "missing_security_headers": missing_headers,
                "data": parsed_body,
            }
    except HTTPError as exc:
        return {
            "path": path,
            "url": url,
            "reachable": True,
            "status_code": exc.code,
            "unauthenticated_access": exc.code == 200,
            "server_header": exc.headers.get("Server") if exc.headers else None,
            "present_security_headers": {},
            "missing_security_headers": SECURITY_HEADERS.copy(),
            "data": None,
            "error": f"HTTP {exc.code}",
        }
    except URLError as exc:
        return {
            "path": path,
            "url": url,
            "reachable": False,
            "status_code": None,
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
    }
    for item in endpoint_results:
        if item.get("unauthenticated_access"):
            exposed["open_endpoints"].append(item["path"])
        srv = item.get("server_header")
        if srv and srv not in exposed["server_versions"]:
            exposed["server_versions"].append(srv)
        payload = item.get("data")
        if isinstance(payload, dict):
            for key in ("device_id", "device_name", "firmware_version", "mqtt_broker", "mqtt_port"):
                if key in payload and payload[key] is not None and exposed[key] is None:
                    exposed[key] = payload[key]
    return exposed


def build_findings(endpoint_results: list[dict]) -> list[dict]:
    findings = []
    for r in endpoint_results:
        if r.get("unauthenticated_access") and r.get("path") in ("/config", "/snapshot", "/devices"):
            findings.append({
                "severity": "HIGH" if r["path"] == "/config" else "MEDIUM",
                "type": "unauthenticated_sensitive_endpoint",
                "endpoint": r["path"],
                "detail": f"Endpoint {r['path']} returned HTTP 200 without authentication.",
            })
        status = r.get("status_code")
        successful_response = status is None or 200 <= status < 400
        if r.get("reachable") and successful_response and r.get("missing_security_headers"):
            findings.append({
                "severity": "LOW",
                "type": "missing_security_headers",
                "endpoint": r["path"],
                "missing": r["missing_security_headers"],
            })
    return findings


def scan_http_target(name: str, base_url: str, endpoints: list[str], timeout: float = 2.0) -> dict:
    results = [fetch_endpoint(base_url, ep, timeout=timeout) for ep in endpoints]
    any_reachable = any(r["reachable"] for r in results)
    exposed_info = extract_exposed_info(results)
    findings = build_findings(results)
    return {
        "target_name": name,
        "base_url": base_url,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "reachable": any_reachable,
        "exposed_info": exposed_info,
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
        exposed_clean = {k: v for k, v in dev["exposed_info"].items() if k != "open_endpoints" and v}
        print(f"=== {dev['target_name']} ({dev['base_url']}) ===")
        print(f"Reachable: {dev['reachable']}")
        print(f"Open endpoints (HTTP 200): {dev['exposed_info']['open_endpoints']}")
        print(f"Exposed info: {exposed_clean}")
        print(f"Findings count: {len(dev['findings'])}")
        for f in dev["findings"]:
            if f["type"] == "unauthenticated_sensitive_endpoint":
                print(f"  - [{f['severity']}] {f['endpoint']}: {f['detail']}")
        print()


if __name__ == "__main__":
    output = scan_all_devices()
    print_summary(output)
