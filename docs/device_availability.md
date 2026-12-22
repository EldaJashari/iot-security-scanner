# Device Availability and Change Detection

The scanner remembers every device it has seen and reports whether each one is
online, offline or back online.
Module: `scanner/device_availability.py`. Tests: `tests/test_device_availability.py`.

## States

| Status | Meaning |
| --- | --- |
| Online | This scan found the device. |
| Offline | The scan checked properly and the device was not there. |
| Unknown | The scan could not check the device. Its last confirmed state is kept and it is not counted as offline. |

| Change | Meaning |
| --- | --- |
| Newly discovered | Seen for the first time in this scan mode. |
| Went offline | Online before, not found now. |
| Returned online | Was confirmed offline, found again now. |
| No change | Same state as before. |
| Not verified | Goes with the Unknown status. |

## How it decides

- **Identity:** a device is recognised by its device ID, not its IP address, because Docker can assign another IP after a restart. The broker has no ID and is recognised by name. An unidentified host can only be recognised by its IP address.
- **Evidence for online:** an open port, MQTT telemetry, or Docker listing the container on the `iot-security-lab` network. A running container whose service does not answer counts as online, and the reason says so.
- **Evidence for offline:** the network check completed and the device is not on the lab network any more.
- **Separate modes:** lab scans are compared only with lab scans, and ordinary scans only with ordinary scans.
- Offline devices are never deleted.

## Where the results appear

- **JSON report:** a new `availability` section (summary and one record per known device, with first seen, last seen, offline since and reason), `inventory.offline_devices`, and `evidence.lab_endpoints`. All fields are additions, so older reports still load. Devices in older reports are picked up automatically.
- **Dashboard:** a **Device Availability** page with the change history, offline devices in **Device Inventory**, and a warning on the overview when a device is offline.

## Changes to existing change detection

- A device with a new IP address is reported as *changed*, not as one lost and one new device.
- The comparison uses the previous scan from the same mode.
- The Scan History page drew its table once per report. It is now drawn once.

## Demo

1. `docker compose up -d --build`, start the dashboard and run a scan in **IoT Lab (Docker)** mode.
2. `docker compose stop smart-plug`, then scan again. The plug is **Offline / Went offline** and stays in the inventory.
3. `docker compose start smart-plug`, then scan again. The plug is **Online / Returned online**.

Keep at least one device running: with an empty lab network the scanner stops with an error instead of reporting.
