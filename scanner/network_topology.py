"""Network topology built only from evidence in a scan report.

Nodes are the known devices. A link is added only when the report contains a
reason for it, and every link carries that reason:

* ``confirmed`` - the scan captured the communication itself: an MQTT message
  that names the device arrived through the broker.
* ``inferred``  - something points to the link, but no traffic was captured:
  a device claims it in an HTTP response, or it is a known MQTT client that
  sent nothing during the scan.

Being on the same network is never treated as a link. The scanner's own test
connections are not drawn.
"""

from __future__ import annotations

import ipaddress
import json
import math
from html import escape
from urllib.parse import urlsplit

from scanner import device_availability

SCHEMA_VERSION = "1.0"
CONFIRMED = "confirmed"
INFERRED = "inferred"

BROKER = "broker"
DEVICE = "device"


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


# --------------------------------------------------------------------------
# Nodes
# --------------------------------------------------------------------------

def _known_devices(report: dict) -> list[dict]:
    stored = _dict(report.get("availability")).get("devices")
    if isinstance(stored, list):
        return [item for item in stored if isinstance(item, dict) and item.get("key")]
    # Report from before availability tracking: use what that scan observed.
    return [dict(item, key=key, availability=device_availability.ONLINE)
            for key, item in device_availability.observe_devices(report).items()]


def _build_nodes(report: dict) -> list[dict]:
    mqtt = _dict(_dict(report.get("evidence")).get("mqtt"))
    nodes = []
    for item in _known_devices(report):
        ports = item.get("ports") or []
        is_broker = (item.get("device_type") == "IoT Communication Server"
                     or (item.get("ip_address") is not None and item.get("ip_address") == mqtt.get("host")
                         and mqtt.get("port") in ports))
        nodes.append({
            "id": item["key"],
            "label": str(item.get("device_name") or item.get("device_id") or "Unknown Device"),
            "role": BROKER if is_broker else DEVICE,
            "device_type": item.get("device_type"),
            "device_id": item.get("device_id"),
            "ip_address": item.get("ip_address"),
            "ports": ports,
            "availability": item.get("availability"),
        })
    return nodes


# --------------------------------------------------------------------------
# Links
# --------------------------------------------------------------------------

class _Links:
    """Collects links and merges several pieces of evidence for the same one."""

    def __init__(self):
        self.items: dict[tuple, dict] = {}

    def add(self, source, target, protocol, status, reason, evidence):
        if source["id"] == target["id"]:
            return
        link = self.items.setdefault((source["id"], target["id"], protocol), {
            "source": source["id"], "target": target["id"],
            "source_name": source["label"], "target_name": target["label"],
            "protocol": protocol, "status": status, "reasons": [], "evidence": [],
        })
        if status == CONFIRMED:
            link["status"] = CONFIRMED
        if reason not in link["reasons"]:
            link["reasons"].append(reason)
        link["evidence"].append(evidence)

    def exists(self, source, target, protocol):
        return (source["id"], target["id"], protocol) in self.items


def _parse_payload(sample) -> dict:
    payload = _dict(sample).get("payload")
    try:
        return _dict(json.loads(payload)) if isinstance(payload, str) else {}
    except json.JSONDecodeError:
        return {}


def _find_broker(nodes, mqtt):
    brokers = [node for node in nodes if node["role"] == BROKER]
    exact = [node for node in brokers if node["ip_address"] == mqtt.get("host")]
    return exact[0] if exact else brokers[0] if len(brokers) == 1 else None


def _add_captured_messages(links, by_device_id, broker, mqtt):
    checks = _dict(mqtt.get("checks"))
    captures = [item for item in _list(checks.get("subscribe")) if isinstance(item, dict)]
    captures.append(_dict(checks.get("wildcard_subscribe")))
    for capture in captures:
        sample = _dict(capture.get("sample_message"))
        payload = _parse_payload(sample)
        device = by_device_id.get(payload.get("device_id")) if isinstance(payload.get("device_id"), str) else None
        if device is None:
            continue
        topic = sample.get("topic")
        links.add(device, broker, "MQTT", CONFIRMED, f"Message captured on topic {topic}.", {
            "source": "MQTT scanner", "topic": topic,
            "messages_received": capture.get("messages_received"),
            "message_timestamp": payload.get("timestamp"),
        })


def _add_silent_clients(links, by_device_id, broker, report):
    for row in _list(_dict(report.get("inventory")).get("devices")):
        if not isinstance(row, dict) or row.get("protocol") != "MQTT" or row.get("port") is not None:
            continue
        device = by_device_id.get(row.get("device_id"))
        if device and not links.exists(device, broker, "MQTT"):
            links.add(device, broker, "MQTT", INFERRED,
                      "Known MQTT client, but no message was captured in this scan.",
                      {"source": "Device inventory", "associated_device": row.get("associated_device")})


def _same_broker(claimed_host, claimed_port, broker) -> bool:
    if not isinstance(claimed_host, str) or not claimed_host or claimed_port not in broker["ports"]:
        return False
    try:
        return str(ipaddress.ip_address(claimed_host)) == broker["ip_address"]
    except ValueError:
        return True  # A host name: only the port can be compared.


def _add_http_claims(links, nodes, by_device_id, broker, evidence) -> list[dict]:
    """Add links that a device states about itself in an open HTTP response."""
    unresolved = []
    by_endpoint = {(node["ip_address"], port): node for node in nodes for port in node["ports"]}
    for result in _list(evidence.get("http")):
        result = _dict(result)
        try:
            url = urlsplit(str(result.get("base_url") or ""))
            source = by_endpoint.get((url.hostname, url.port))
        except ValueError:
            continue
        source = source or by_device_id.get(_dict(result.get("exposed_info")).get("device_id"))
        if source is None:
            continue
        for endpoint in _list(result.get("endpoints")):
            endpoint = _dict(endpoint)
            data, path = _dict(endpoint.get("data")), endpoint.get("path")
            claimed_host = data.get("mqtt_broker")
            if claimed_host:
                origin = {"source": f"HTTP response from {source['label']}", "endpoint": path,
                          "mqtt_broker": claimed_host, "mqtt_port": data.get("mqtt_port")}
                if broker and _same_broker(claimed_host, data.get("mqtt_port"), broker):
                    links.add(source, broker, "MQTT", INFERRED,
                              f"{path} names {claimed_host}:{data.get('mqtt_port')} as its broker. "
                              "No traffic was captured.", origin)
                else:
                    unresolved.append({"claimed_by": source["label"], "endpoint": path,
                                       "claim": f"MQTT broker {claimed_host}:{data.get('mqtt_port')}",
                                       "reason": "No matching broker is known."})
            for item in _list(data.get("connected_devices")):
                item = _dict(item)
                device_id = item.get("device_id")
                target = by_device_id.get(device_id) if isinstance(device_id, str) else None
                if target is None:
                    unresolved.append({"claimed_by": source["label"], "endpoint": path,
                                       "claim": f"Connected device {device_id}",
                                       "reason": "The scan does not know this device."})
                    continue
                reason = f"{path} lists {device_id} as connected. No traffic was captured."
                if target["availability"] == device_availability.OFFLINE:
                    reason += " The scan found that device offline."
                links.add(source, target, str(item.get("protocol") or "Unknown").upper(), INFERRED, reason,
                          {"source": f"HTTP response from {source['label']}", "endpoint": path, "listed": item})
    return unresolved


def build_topology(report: dict) -> dict:
    """Return the ``topology`` section for a report."""
    evidence = _dict(report.get("evidence"))
    mqtt = _dict(evidence.get("mqtt"))
    nodes = _build_nodes(report)
    by_device_id = {node["device_id"]: node for node in nodes if node["device_id"]}
    broker = _find_broker(nodes, mqtt)

    links = _Links()
    if broker:
        _add_captured_messages(links, by_device_id, broker, mqtt)
        _add_silent_clients(links, by_device_id, broker, report)
    unresolved = _add_http_claims(links, nodes, by_device_id, broker, evidence)

    items = sorted(links.items.values(),
                   key=lambda item: (item["status"] != CONFIRMED, item["source_name"], item["target_name"]))
    linked = {item[end] for item in items for end in ("source", "target")}
    return {
        "schema_version": SCHEMA_VERSION,
        "nodes": nodes,
        "links": items,
        "unresolved_claims": unresolved,
        "summary": {
            "devices": len(nodes),
            "confirmed_links": sum(1 for item in items if item["status"] == CONFIRMED),
            "inferred_links": sum(1 for item in items if item["status"] == INFERRED),
            "devices_without_links": sum(1 for node in nodes if node["id"] not in linked),
        },
    }


# --------------------------------------------------------------------------
# Drawing (plain SVG, no extra dependency)
# --------------------------------------------------------------------------

_BOX_W, _BOX_H = 196, 68
_COLORS = {"MQTT": "#3B82F6", "HTTP": "#F59E0B"}
_OTHER_COLOR = "#9CA3AF"
_STATUS_COLORS = {"Online": "#10B981", "Offline": "#EF4444"}


def _ring_order(nodes, links):
    """Place the best connected device between its neighbours to avoid crossings."""
    # Sorted by ID, so a device keeps its place when its status changes.
    ids = sorted(node["id"] for node in nodes)
    neighbours = {node_id: [] for node_id in ids}
    for link in links:
        if link["source"] in neighbours and link["target"] in neighbours:
            neighbours[link["source"]].append(link["target"])
            neighbours[link["target"]].append(link["source"])
    if not ids:
        return []
    hub = max(ids, key=lambda node_id: len(neighbours[node_id]))
    near = sorted(set(neighbours[hub]))
    rest = [node_id for node_id in ids if node_id != hub and node_id not in near]
    order = [hub, *near[0::2], *rest, *reversed(near[1::2])]
    by_id = {node["id"]: node for node in nodes}
    return [by_id[node_id] for node_id in order]


def _edge_point(center, other):
    """Point where the line from center to other leaves center's box."""
    dx, dy = other[0] - center[0], other[1] - center[1]
    if not dx and not dy:
        return center
    scale = min((_BOX_W / 2 + 5) / abs(dx) if dx else math.inf,
                (_BOX_H / 2 + 5) / abs(dy) if dy else math.inf)
    return center[0] + dx * scale, center[1] + dy * scale


def _short(text, limit):
    text = "".join(char for char in str(text) if char.isprintable())
    return escape(text if len(text) <= limit else text[:limit - 1] + "\u2026")


def render_svg(topology: dict, links: list[dict] | None = None) -> str:
    """Draw the topology: broker in the centre, solid = confirmed, dashed = inferred."""
    nodes = _list(topology.get("nodes"))
    links = _list(topology.get("links")) if links is None else links
    center = next((node for node in nodes if node.get("role") == BROKER), None)
    # Use all links for the layout so that filtering does not move the devices.
    ring = _ring_order([node for node in nodes if node is not center], _list(topology.get("links")))
    radius_x, radius_y = max(430, len(ring) * 48), max(235, len(ring) * 26)
    width, height = 2 * radius_x + _BOX_W + 40, 2 * radius_y + _BOX_H + 90
    cx, cy = width / 2, (height - 50) / 2

    position = {center["id"]: (cx, cy)} if center else {}
    for index, node in enumerate(ring):
        angle = math.pi / 2 + 2 * math.pi * index / len(ring)
        position[node["id"]] = (cx + radius_x * math.cos(angle), cy + radius_y * math.sin(angle))

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0f} {height:.0f}" '
           f'width="{width:.0f}" height="{height:.0f}" font-family="Segoe UI, Arial, sans-serif">',
           f'<rect width="{width:.0f}" height="{height:.0f}" rx="10" fill="#0B0F19"/><defs>']
    for name, color in {**_COLORS, "OTHER": _OTHER_COLOR}.items():
        out.append(f'<marker id="arrow-{name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
                   f'markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="{color}"/></marker>')
    out.append("</defs>")

    for link in links:
        if link["source"] not in position or link["target"] not in position:
            continue
        start, end = position[link["source"]], position[link["target"]]
        (x1, y1), (x2, y2) = _edge_point(start, end), _edge_point(end, start)
        known = link["protocol"] in _COLORS
        color = _COLORS.get(link["protocol"], _OTHER_COLOR)
        dash = "" if link["status"] == CONFIRMED else ' stroke-dasharray="7 6" stroke-opacity="0.8"'
        out.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{color}" '
                   f'stroke-width="2"{dash} marker-end="url(#arrow-{link["protocol"] if known else "OTHER"})"/>')

    for node in nodes:
        x, y = position[node["id"]]
        left, top = x - _BOX_W / 2, y - _BOX_H / 2
        offline = node.get("availability") == device_availability.OFFLINE
        status = str(node.get("availability") or "Unknown")
        border = "#3B82F6" if node is center else "#334155"
        extra = ' stroke-dasharray="4 4"' if offline else ""
        text = "#9CA3AF" if offline else "#F9FAFB"
        ports = ", ".join(str(port) for port in node.get("ports") or [])
        address = str(node.get("ip_address") or "No IP address") + (f" : {ports}" if ports else "")
        out.append(
            f'<rect x="{left:.1f}" y="{top:.1f}" width="{_BOX_W}" height="{_BOX_H}" rx="8" fill="#111827" '
            f'stroke="{border}" stroke-width="{2 if node is center else 1.2}"{extra}/>'
            f'<text x="{x:.1f}" y="{top + 23:.1f}" text-anchor="middle" font-size="14" font-weight="600" '
            f'fill="{text}">{_short(node["label"], 25)}</text>'
            f'<text x="{x:.1f}" y="{top + 41:.1f}" text-anchor="middle" font-size="12" fill="#9CA3AF">'
            f'{_short(address, 30)}</text>'
            f'<text x="{x:.1f}" y="{top + 58:.1f}" text-anchor="middle" font-size="11.5" '
            f'fill="{_STATUS_COLORS.get(status, "#F59E0B")}">{_short(status, 20)}</text>')

    x, y = 24, height - 22
    for label, color, dash in (("MQTT", _COLORS["MQTT"], ""), ("HTTP", _COLORS["HTTP"], ""),
                               ("Confirmed", "#F9FAFB", ""), ("Inferred", "#F9FAFB", ' stroke-dasharray="7 6"')):
        out.append(f'<line x1="{x}" y1="{y}" x2="{x + 40}" y2="{y}" stroke="{color}" stroke-width="2"{dash}/>'
                   f'<text x="{x + 48}" y="{y + 4}" font-size="12.5" fill="#D1D5DB">{label}</text>')
        x += 140
    out.append("</svg>")
    return "".join(out)
