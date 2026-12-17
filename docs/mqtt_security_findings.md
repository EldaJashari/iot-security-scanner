# MQTT Security Findings — Mosquitto Lab Broker

## 1. Scope & Targets
- **Modules:**
  - MQTT Security Scanner (`scanner/mqtt_scanner.py`)
  - Risk Analyzer (`scanner/risk_analyzer.py`)
  - Report Generator (`scanner/report_generator.py`)
- **Unit Tests:** `tests/test_mqtt_scanner.py`, `tests/test_risk_analyzer.py`, `tests/test_report_generator.py` (`Ran 19 tests ... OK`, including the HTTP scanner tests)
- **Target Scanned:** Mosquitto broker `127.0.0.1:1883` (Docker container `iot-mosquitto`, `eclipse-mosquitto:2`)
- **Lab topics checked:** `iot/sensor/data`, `iot/security-test`
- **How to run:**
  ```
  docker compose up -d
  python lab/sensor/smart_sensor.py        # optional, in a second terminal, so real data is captured
  python -m scanner.mqtt_scanner
  python -m unittest discover -s tests -v
  ```
  The JSON report is written to `reports/generated/` (this folder is in `.gitignore`).

## 2. Checks Performed
| # | Check | How it is tested |
|---|-------|------------------|
| 1 | Anonymous connection | Connect with no username/password and read the CONNACK reason code. |
| 2 | Anonymous subscribe | Subscribe to each lab topic, read the SUBACK, and listen for a few seconds to capture real messages. |
| 3 | Anonymous publish | Publish a marked test message (`scanner_test: true`) to `iot/security-test` and confirm it arrives through a second connection. MQTT 3.1.1 brokers drop unauthorized publishes silently, so a PUBACK alone is not treated as proof. |
| 4 | Wildcard subscribe | Subscribe to `#` (every topic). |
| 5 | `$SYS` disclosure | Subscribe to `$SYS/broker/version`. |
| 6 | Missing TLS | Check whether a TLS listener exists on port `8883`. |

The publish test only writes to `iot/security-test` by default so that the sensor's real data on `iot/sensor/data` is not polluted.

## 3. Observed Scan Behavior
- **Lab broker (`allow_anonymous true`):** Reachable. All six checks produced findings: 7 findings in total (3 High, 3 Medium, 1 Low).
- With `smart_sensor.py` running, the scanner received live sensor data (`device_id`, `temperature`, `humidity`) on `iot/sensor/data` without credentials.
- The publish test message was delivered and confirmed on `iot/security-test`.
- **Hardened broker (`allow_anonymous false`, for comparison):** Anonymous connection refused (`Not authorized`). Only `mqtt_no_tls` (Medium) remained.
- **Broker not running:** Reported as `Reachable: False` with no findings and no crash.

## 4. Security Findings & Severity
Severity is based on **impact** (what an attacker could do) and **evidence** (whether the scanner proved it). Confirmed findings keep their impact level; unconfirmed ones are lowered one level; findings where real device data was received are raised one level.

| Severity | Finding | Evidence |
|----------|---------|----------|
| **High** | Anonymous subscribe to `iot/sensor/data` | Live sensor messages received without credentials (raised from Medium because real data was exposed). |
| **High** | Anonymous publish to `iot/security-test` | Unique test marker published and delivery confirmed. An attacker could inject fake readings or commands. |
| **High** | Wildcard subscribe (`#`) | One anonymous client can read all traffic on the broker. |
| **Medium** | Anonymous connections allowed | CONNACK `Success` with no username or password. |
| **Medium** | Anonymous subscribe to `iot/security-test` | SUBACK granted (no data seen during the listening window). |
| **Medium** | MQTT without TLS | Plaintext on port 1883, no listener on 8883. Payloads and credentials can be sniffed. |
| **Low** | Broker version disclosed via `$SYS` | `$SYS/broker/version` readable (e.g. `mosquitto version 2.0.x`). |

## 5. Recommendations
1. **Disable anonymous access:** set `allow_anonymous false` and add a `password_file` (created with `mosquitto_passwd`).
2. **Use ACLs:** add an `acl_file` so each device can only write its own topic and read what it needs (for example, the sensor user gets `topic write iot/sensor/data`). Deny `#` and restrict `$SYS/#`.
3. **Encrypt transport:** add a TLS listener on port `8883` (`cafile`, `certfile`, `keyfile`) and turn off the plaintext listener outside the isolated lab.
4. **Keep Mosquitto updated** and keep the broker bound to `127.0.0.1` (as in our `docker-compose.yml`) or a private network.

Example hardened `mosquitto.conf` (not applied to the shared lab, because anonymous access is intentional for the demo):
```
listener 8883 0.0.0.0
allow_anonymous false
password_file /mosquitto/config/passwd
acl_file /mosquitto/config/acl
cafile /mosquitto/config/certs/ca.crt
certfile /mosquitto/config/certs/server.crt
keyfile /mosquitto/config/certs/server.key
```

## 6. JSON Report Format
Each finding in the report includes `timestamp`, `device`, `finding`, `severity` and `recommendation`, plus `type`, `detail`, `topic`, `evidence` and `severity_reasoning`. A `summary` block counts High / Medium / Low findings.
