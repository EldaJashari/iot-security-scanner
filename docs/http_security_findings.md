# HTTP Security Findings — IoT Camera & IoT Gateway

## 1. Scope & Targets
- **Module:** HTTP Security Scanner (`scanner/http_scanner.py`)
- **Unit Tests:** `tests/test_http_scanner.py` (`Ran 3 tests ... OK`)
- **Targets Scanned:**
  - **IoT Camera:** `http://127.0.0.1:8080` (`/`, `/status`, `/config`, `/snapshot`)
  - **IoT Gateway:** `http://127.0.0.1:8081` (`/`, `/status`, `/devices`, `/config`)

## 2. Observed Scan Behavior
- **IoT Camera (`127.0.0.1:8080`):** Active during testing; endpoints `/`, `/status`, `/config`, and `/snapshot` responded with HTTP `200` without authentication.
- **IoT Gateway (`127.0.0.1:8081`):** Reported as unreachable (`Reachable: False`) when no mock gateway service was running on port `8081`.

## 3. Security Findings & Exposed Information
- **Unauthenticated Sensitive Endpoints:** Sensitive or operational endpoints (`/config`, `/snapshot`) accessible with HTTP `200` without authentication increase the risk of unauthorized configuration inspection or data exposure.
- **Exposed Device & Service Metadata:** HTTP responses and headers can expose device identifiers, firmware versions, MQTT broker details (`mqtt_broker`, `mqtt_port`), and HTTP server banner information (`Server`).
- **Missing HTTP Security Headers:** Responses checked for `X-Content-Type-Options`, `Cache-Control`, and `Content-Security-Policy` may lack hardening headers depending on endpoint configuration.

## 4. Recommendations
1. **Enforce Authentication & Authorization:** Require authentication (e.g., token/session or mTLS/local access controls) on `/config`, `/snapshot`, and management endpoints.
2. **Minimize Information Disclosure:** Avoid exposing internal network/MQTT broker details and verbose server banners on unauthenticated endpoints.
3. **Add Security Headers:** Configure `X-Content-Type-Options: nosniff`, appropriate `Cache-Control` directives for sensitive/dynamic responses, and `Content-Security-Policy` where HTML/web content is served.
4. **Encrypt Transport:** Use TLS/HTTPS instead of plain HTTP for sensitive device management and telemetry traffic.


## Perditesimi i skemes dhe verifikimit (HTTP Scanner)
- Fushat e reja: auth_status, redirect_endpoints, fingerprint_evidence.classification (unknown / partial / identified), fingerprint_evidence.match_confidence.
- 302 dhe 401/403 nuk raportohen me si unauthenticated_access te rreme.
- evidence teknike mbahet e ndare nga pershkrimi, me deduplikim dhe mbrojtje per elemente jo-dict te open_endpoints.
- Shembull fushe: target_name, reachable, redirect_endpoints, fingerprint_evidence, findings.
