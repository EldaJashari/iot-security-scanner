"""MQTT telemetry simulator for the smart thermostat lab device."""

import json
import logging
import os
import random
import signal
import threading
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt

BROKER = os.environ.get("MQTT_BROKER", "127.0.0.1")
PORT = int(os.environ.get("MQTT_PORT", "1883"))
DEVICE_ID = "smart-thermostat-01"
TOPIC = f"iot/thermostat/{DEVICE_ID}/data"
PUBLISH_INTERVAL = max(1.0, float(os.environ.get("PUBLISH_INTERVAL", "5")))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOGGER = logging.getLogger("smart-thermostat")


class Thermostat:
    def __init__(self, client=None, interval=PUBLISH_INTERVAL, rng=None):
        self.interval = max(0.1, float(interval))
        self.rng = rng or random.Random()
        self.temperature = 22.0
        self.humidity = 45.0
        self.stopping = threading.Event()
        self.connected = threading.Event()
        self.client = client or mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID, protocol=mqtt.MQTTv311
        )
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        if hasattr(self.client, "reconnect_delay_set"):
            self.client.reconnect_delay_set(min_delay=1, max_delay=30)

    def _on_connect(self, _client, _userdata, _flags, reason_code, _properties):
        if getattr(reason_code, "value", reason_code) == 0:
            self.connected.set()
            LOGGER.info("Connected to MQTT broker at %s:%s", BROKER, PORT)
        else:
            self.connected.clear()
            LOGGER.warning("MQTT connection failed: %s", reason_code)

    def _on_disconnect(self, _client, _userdata, _flags, reason_code, _properties):
        self.connected.clear()
        LOGGER.warning("Disconnected from MQTT broker: %s", reason_code)

    def reading(self):
        self.temperature = min(24.0, max(20.0, self.temperature + self.rng.uniform(-0.25, 0.25)))
        self.humidity = min(55.0, max(35.0, self.humidity + self.rng.uniform(-0.8, 0.8)))
        return {
            "device_id": DEVICE_ID,
            "device_type": "smart_thermostat",
            "temperature_c": round(self.temperature, 1),
            "humidity_percent": round(self.humidity, 1),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def publish_once(self):
        if not self.connected.is_set():
            return False
        payload = json.dumps(self.reading())
        result = self.client.publish(TOPIC, payload, qos=1)
        if result.rc == mqtt.MQTT_ERR_SUCCESS:
            LOGGER.info("Published telemetry to %s: %s", TOPIC, payload)
            return True
        LOGGER.warning("Telemetry publish failed with code %s", result.rc)
        return False

    def run(self):
        LOGGER.info("Starting Smart Thermostat")
        self.client.connect_async(BROKER, PORT, keepalive=60)
        self.client.loop_start()
        try:
            while not self.stopping.is_set():
                self.publish_once()
                self.stopping.wait(self.interval)
        finally:
            self.client.loop_stop()
            self.client.disconnect()
            LOGGER.info("Smart Thermostat stopped")


def main():
    device = Thermostat()
    signal.signal(signal.SIGTERM, lambda *_: device.stopping.set())
    signal.signal(signal.SIGINT, lambda *_: device.stopping.set())
    device.run()


if __name__ == "__main__":
    main()
