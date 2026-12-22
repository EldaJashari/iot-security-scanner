"""MQTT Security Scanner.

Checks an MQTT broker in the lab for insecure configuration:
  - anonymous connections
  - anonymous subscribe / publish on the lab topics
  - wildcard subscription to every topic ("#")
  - broker information disclosure through $SYS topics
  - missing TLS listener (8883)

The scanner only collects raw findings with evidence. Severity and
mitigation are added by risk_analyzer.py, and the JSON report is written
by report_generator.py.

Only scan the project's own lab broker (127.0.0.1:1883) or systems the
team has explicit permission to test.
"""

import json
import socket
import threading
import time
import uuid
from datetime import datetime, timezone

import paho.mqtt.client as mqtt

DEFAULT_BROKER = "127.0.0.1"
DEFAULT_PORT = 1883
DEFAULT_TLS_PORT = 8883

LAB_TOPICS = [
    "iot/sensor/data",
    "iot/thermostat/smart-thermostat-01/data",
    "iot/door-lock/smart-door-lock-01/data",
    "iot/motion-detector/motion-detector-01/data",
    "iot/smart-plug/smart-plug-01/data",
    "iot/security-test",
]

# Publish tests send a clearly marked test message. They are only sent to
# the dedicated test topic by default so real sensor data is not polluted.
DEFAULT_PUBLISH_TOPICS = ["iot/security-test"]

SYS_TOPIC = "$SYS/broker/version"
WILDCARD_TOPIC = "#"

SUBACK_FAILURE_CODES = {0x80, 0x87, 0x8F, 0x91, 0x97, 0x9E, 0xA1, 0xA2}


def _new_client(client_id_prefix: str = "iot-scanner") -> mqtt.Client:
    """Create a paho-mqtt v2 client with no username/password (anonymous)."""
    client_id = f"{client_id_prefix}-{uuid.uuid4().hex[:8]}"
    return mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=client_id,
        protocol=mqtt.MQTTv311,
    )


def _reason_value(reason_code) -> int:
    """Return the numeric value of a paho ReasonCode (or an int)."""
    return reason_code.value if hasattr(reason_code, "value") else int(reason_code)


def check_tcp_port(host: str, port: int, timeout: float = 2.0) -> bool:
    """Return True if a TCP connection to host:port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_anonymous_connection(host: str, port: int, timeout: float = 5.0) -> dict:
    """Try to connect without credentials and report the CONNACK result."""
    result = {
        "check": "anonymous_connection",
        "allowed": False,
        "reason_code": None,
        "error": None,
    }
    done = threading.Event()
    client = _new_client()

    def on_connect(_client, _userdata, _flags, reason_code, _properties):
        result["reason_code"] = str(reason_code)
        result["allowed"] = _reason_value(reason_code) == 0
        done.set()

    client.on_connect = on_connect
    try:
        client.connect(host, port, keepalive=30)
        client.loop_start()
        if not done.wait(timeout):
            result["error"] = "Timed out waiting for CONNACK"
    except OSError as exc:
        result["error"] = str(exc)
    finally:
        client.loop_stop()
        try:
            client.disconnect()
        except Exception:
            pass
    return result


def test_anonymous_subscribe(host: str, port: int, topic: str, listen_seconds: float = 6.0) -> dict:
    """Subscribe anonymously and record whether the broker accepts it.

    The client also listens for a short time so that, if a device is
    publishing on the topic, a sample message is captured as evidence that
    its data can be read without authentication.
    """
    result = {
        "check": "anonymous_subscribe",
        "topic": topic,
        "allowed": False,
        "granted_qos": None,
        "messages_received": 0,
        "sample_message": None,
        "error": None,
    }
    connected = threading.Event()
    subscribed = threading.Event()
    client = _new_client()

    def on_connect(_client, _userdata, _flags, reason_code, _properties):
        if _reason_value(reason_code) == 0:
            connected.set()
        else:
            result["error"] = f"Connection refused: {reason_code}"
            connected.set()

    def on_subscribe(_client, _userdata, _mid, reason_code_list, _properties):
        code = _reason_value(reason_code_list[0]) if reason_code_list else 0x80
        result["granted_qos"] = code if code not in SUBACK_FAILURE_CODES else None
        result["allowed"] = code not in SUBACK_FAILURE_CODES
        subscribed.set()

    def on_message(_client, _userdata, msg):
        result["messages_received"] += 1
        if result["sample_message"] is None:
            payload = msg.payload.decode("utf-8", errors="replace")
            result["sample_message"] = {"topic": msg.topic, "payload": payload[:300]}

    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_message = on_message
    try:
        client.connect(host, port, keepalive=30)
        client.loop_start()
        if not connected.wait(5) or result["error"]:
            result["error"] = result["error"] or "Timed out waiting for CONNACK"
            return result
        client.subscribe(topic, qos=0)
        if not subscribed.wait(5):
            result["error"] = "Timed out waiting for SUBACK"
            return result
        if result["allowed"] and listen_seconds > 0:
            time.sleep(listen_seconds)
    except OSError as exc:
        result["error"] = str(exc)
    finally:
        client.loop_stop()
        try:
            client.disconnect()
        except Exception:
            pass
    return result


def test_anonymous_publish(host: str, port: int, topic: str, timeout: float = 5.0) -> dict:
    """Publish a marked test message anonymously and verify it was delivered.

    MQTT 3.1.1 brokers silently drop unauthorized publishes, so a PUBACK
    alone does not prove the publish was accepted. The scanner subscribes to
    the same topic with a second connection and confirms that the unique
    marker arrives.
    """
    marker = f"scanner-test-{uuid.uuid4().hex[:12]}"
    payload = json.dumps({
        "scanner_test": True,
        "marker": marker,
        "note": "MQTT security scanner publish test - safe to ignore",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    result = {
        "check": "anonymous_publish",
        "topic": topic,
        "allowed": False,
        "delivery_confirmed": False,
        "marker": marker,
        "error": None,
    }

    received = threading.Event()
    listener_ready = threading.Event()
    listener = _new_client("iot-scanner-listener")

    def on_listener_connect(_client, _userdata, _flags, reason_code, _properties):
        if _reason_value(reason_code) == 0:
            _client.subscribe(topic, qos=1)

    def on_listener_subscribe(_client, _userdata, _mid, _codes, _properties):
        listener_ready.set()

    def on_listener_message(_client, _userdata, msg):
        if marker in msg.payload.decode("utf-8", errors="replace"):
            received.set()

    listener.on_connect = on_listener_connect
    listener.on_subscribe = on_listener_subscribe
    listener.on_message = on_listener_message

    publisher = _new_client("iot-scanner-publisher")
    pub_connected = threading.Event()
    pub_ok = {"value": False}

    def on_pub_connect(_client, _userdata, _flags, reason_code, _properties):
        pub_ok["value"] = _reason_value(reason_code) == 0
        pub_connected.set()

    publisher.on_connect = on_pub_connect

    try:
        listener.connect(host, port, keepalive=30)
        listener.loop_start()
        listener_ready.wait(timeout)

        publisher.connect(host, port, keepalive=30)
        publisher.loop_start()
        if not pub_connected.wait(timeout) or not pub_ok["value"]:
            result["error"] = "Anonymous publisher could not connect"
            return result

        info = publisher.publish(topic, payload, qos=1)
        info.wait_for_publish(timeout)
        result["allowed"] = info.is_published()
        result["delivery_confirmed"] = received.wait(timeout) if listener_ready.is_set() else False
        if result["allowed"] and not listener_ready.is_set():
            result["error"] = "PUBACK received, but delivery could not be confirmed (subscribe denied)"
    except (OSError, RuntimeError, ValueError) as exc:
        result["error"] = str(exc)
    finally:
        for c in (publisher, listener):
            c.loop_stop()
            try:
                c.disconnect()
            except Exception:
                pass
    return result


def build_findings(host: str, port: int, checks: dict) -> list[dict]:
    """Turn the raw check results into findings with evidence.

    Each finding has a "type" that risk_analyzer.py uses to assign
    severity and a mitigation recommendation.
    """
    findings = []
    target = f"{host}:{port}"

    anon = checks.get("anonymous_connection", {})
    if anon.get("allowed"):
        findings.append({
            "type": "mqtt_anonymous_connection",
            "target": target,
            "detail": "Broker accepted a connection without username or password.",
            "evidence": {"connack": anon.get("reason_code")},
            "confirmed": True,
        })

    for sub in checks.get("subscribe", []):
        if not sub.get("allowed"):
            continue
        received = sub.get("messages_received", 0)
        findings.append({
            "type": "mqtt_anonymous_subscribe",
            "target": target,
            "topic": sub["topic"],
            "detail": (
                f"Anonymous client subscribed to '{sub['topic']}'"
                + (f" and received {received} message(s)." if received else ".")
            ),
            "evidence": {
                "granted_qos": sub.get("granted_qos"),
                "messages_received": received,
                "sample_message": sub.get("sample_message"),
            },
            "confirmed": True,
            "data_exposed": received > 0,
        })

    for pub in checks.get("publish", []):
        if not pub.get("allowed"):
            continue
        findings.append({
            "type": "mqtt_anonymous_publish",
            "target": target,
            "topic": pub["topic"],
            "detail": f"Anonymous client published a test message to '{pub['topic']}'.",
            "evidence": {
                "marker": pub.get("marker"),
                "delivery_confirmed": pub.get("delivery_confirmed"),
            },
            "confirmed": bool(pub.get("delivery_confirmed")),
        })

    wildcard = checks.get("wildcard_subscribe", {})
    if wildcard.get("allowed"):
        findings.append({
            "type": "mqtt_wildcard_subscribe",
            "target": target,
            "topic": WILDCARD_TOPIC,
            "detail": "Anonymous client subscribed to '#' (every topic on the broker).",
            "evidence": {
                "messages_received": wildcard.get("messages_received", 0),
                "sample_message": wildcard.get("sample_message"),
            },
            "confirmed": True,
        })

    sys_info = checks.get("sys_topic", {})
    if sys_info.get("allowed") and sys_info.get("sample_message"):
        findings.append({
            "type": "mqtt_sys_info_disclosure",
            "target": target,
            "topic": SYS_TOPIC,
            "detail": "Broker version is readable by anonymous clients through $SYS topics.",
            "evidence": {"broker_version": sys_info["sample_message"]["payload"]},
            "confirmed": True,
        })

    tls = checks.get("tls_port", {})
    # Any CONNACK (accepted or refused) proves an MQTT broker answers on the plaintext port.
    speaks_mqtt = checks.get("anonymous_connection", {}).get("reason_code") is not None
    if speaks_mqtt and not tls.get("open"):
        findings.append({
            "type": "mqtt_no_tls",
            "target": target,
            "detail": (
                f"MQTT is served in plaintext on port {port}; no TLS listener "
                f"found on port {tls.get('port', DEFAULT_TLS_PORT)}."
            ),
            "evidence": {"plaintext_port": port, "tls_port_open": False},
            "confirmed": True,
        })

    return findings


def scan_mqtt_broker(
    host: str = DEFAULT_BROKER,
    port: int = DEFAULT_PORT,
    topics: list[str] | None = None,
    publish_topics: list[str] | None = None,
    listen_seconds: float = 6.0,
    tls_port: int = DEFAULT_TLS_PORT,
) -> dict:
    """Run every MQTT check against one broker and return the raw results."""
    topics = topics if topics is not None else LAB_TOPICS
    publish_topics = publish_topics if publish_topics is not None else DEFAULT_PUBLISH_TOPICS

    result = {
        "target_name": "MQTT Broker",
        "host": host,
        "port": port,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "reachable": check_tcp_port(host, port),
        "checks": {},
        "findings": [],
    }
    if not result["reachable"]:
        result["error"] = f"Could not reach {host}:{port}"
        return result

    checks = result["checks"]
    checks["anonymous_connection"] = check_anonymous_connection(host, port)

    if checks["anonymous_connection"]["allowed"]:
        checks["subscribe"] = [
            test_anonymous_subscribe(host, port, t, listen_seconds=listen_seconds) for t in topics
        ]
        checks["publish"] = [test_anonymous_publish(host, port, t) for t in publish_topics]
        checks["wildcard_subscribe"] = test_anonymous_subscribe(host, port, WILDCARD_TOPIC, listen_seconds=2)
        checks["sys_topic"] = test_anonymous_subscribe(host, port, SYS_TOPIC, listen_seconds=2)

    checks["tls_port"] = {"port": tls_port, "open": check_tcp_port(host, tls_port)}
    result["findings"] = build_findings(host, port, checks)
    return result


def print_summary(scan_result: dict) -> None:
    print(f"=== {scan_result['target_name']} ({scan_result['host']}:{scan_result['port']}) ===")
    print(f"Reachable: {scan_result['reachable']}")
    if not scan_result["reachable"]:
        print(f"Error: {scan_result.get('error')}")
        return
    checks = scan_result["checks"]
    print(f"Anonymous connection allowed: {checks['anonymous_connection']['allowed']}")
    for sub in checks.get("subscribe", []):
        print(f"  Subscribe '{sub['topic']}': allowed={sub['allowed']} messages={sub['messages_received']}")
    for pub in checks.get("publish", []):
        print(f"  Publish   '{pub['topic']}': allowed={pub['allowed']} delivered={pub['delivery_confirmed']}")
    print(f"Findings count: {len(scan_result['findings'])}")
    for f in scan_result["findings"]:
        print(f"  - {f['type']}: {f['detail']}")
    print()


if __name__ == "__main__":
    import argparse

    from scanner import report_generator, risk_analyzer

    parser = argparse.ArgumentParser(description="MQTT security scanner for the IoT lab")
    parser.add_argument("--host", default=DEFAULT_BROKER)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--listen", type=float, default=6.0, help="seconds to listen on each topic")
    parser.add_argument("--no-report", action="store_true", help="do not write a JSON report")
    args = parser.parse_args()

    scan = scan_mqtt_broker(args.host, args.port, listen_seconds=args.listen)
    print_summary(scan)

    analyzed = risk_analyzer.analyze_findings(scan["findings"])
    for f in analyzed:
        print(f"[{f['severity']}] {f['type']}: {f['recommendation']}")

    if not args.no_report:
        report = report_generator.generate_report(
            device=f"{scan['target_name']} ({args.host}:{args.port})",
            findings=analyzed,
            scan_metadata={"scanner": "mqtt_scanner", "reachable": scan["reachable"]},
        )
        path = report_generator.save_report(report)
        print(f"\nReport saved to {path}")
