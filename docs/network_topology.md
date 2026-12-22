# Network Topology

A map of the devices and how they communicate, built only from scan evidence.
Module: `scanner/network_topology.py`. Tests: `tests/test_network_topology.py`.

## Link types

| Line | Status | Evidence needed |
| --- | --- | --- |
| Solid | Confirmed | The MQTT scanner captured a message that names the device, delivered through the broker. |
| Dashed | Inferred | A device states the connection in an HTTP response (`/config`, `/devices`), or it is a known MQTT client that sent nothing during the scan. |

Blue is MQTT and orange is HTTP. Arrows point from the device that publishes, or that claims the connection.

- Two devices on the same network are **not** linked just because both were discovered.
- A claim about a device or broker the scan does not know is listed under "Claims that could not be matched" and is not drawn.
- The scanner's own test connections are not drawn.

## Links in the lab

| Link | Status | Why |
| --- | --- | --- |
| Sensor, thermostat, door lock, motion detector, smart plug to broker | Confirmed | A message from each was captured. |
| Gateway to broker | Inferred | `/config` names `mosquitto:1883`. |
| Gateway to camera and sensor | Inferred | `/devices` lists them. |

## Limits

- The broker accepts anonymous clients, so a message shows which device it *names*, not a verified identity.
- The gateway names its broker by host name. The scan can compare the port, but not resolve the name.

## Where it appears

- **Dashboard:** the **Network Topology** page, with the drawing, a filter, and the evidence for each link. Older reports work too, because the map can be built from the evidence they already contain.
- **JSON report:** a new `topology` section with `nodes`, `links`, `unresolved_claims` and `summary`.
- Offline devices stay on the map, greyed out.

The Finding severity chart now uses the same colours as the severity cards.
