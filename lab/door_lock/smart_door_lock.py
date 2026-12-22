"""Simulated MQTT door lock for the isolated IoT lab."""
import json, logging, os, signal, threading
from datetime import datetime, timezone
import paho.mqtt.client as mqtt

DEVICE_ID = "smart-door-lock-01"
DEVICE_TYPE = "smart_door_lock"
TOPIC = f"iot/door-lock/{DEVICE_ID}/data"
COMMAND_TOPIC = f"iot/door-lock/{DEVICE_ID}/command"
BROKER = os.getenv("MQTT_BROKER", "127.0.0.1")
PORT = int(os.getenv("MQTT_PORT", "1883"))
INSECURE = os.getenv("ALLOW_UNAUTHENTICATED_COMMANDS", "false").lower() == "true"
EXPECTED_TOKEN = os.getenv("DEVICE_COMMAND_TOKEN")
logging.basicConfig(level=logging.INFO)
LOG = logging.getLogger("smart-door-lock")

class DoorLock:
    def __init__(self, client=None):
        self.state = "locked"
        self.client = client or mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID)
        self.client.on_connect = self.connected
        self.client.on_message = self.command
        self.stopping = threading.Event()
    def connected(self, client, *_): client.subscribe(COMMAND_TOPIC)
    def command(self, _client, _userdata, message):
        try:
            value = json.loads(message.payload)
            if not isinstance(value, dict) or value.get("device_id") != DEVICE_ID or value.get("command") not in ("lock", "unlock"): return
            if not INSECURE and (not EXPECTED_TOKEN or not isinstance(value.get("token"), str) or not __import__('hmac').compare_digest(value["token"], EXPECTED_TOKEN)):
                LOG.warning("Unauthenticated command rejected"); return
            state = "locked" if value["command"] == "lock" else "unlocked"
            if state != self.state: LOG.info("State transition: %s -> %s", self.state, state)
            self.state = state
        except (ValueError, UnicodeDecodeError, TypeError): LOG.warning("Invalid command rejected")
    def publish(self):
        self.client.publish(TOPIC, json.dumps({"device_id": DEVICE_ID, "device_type": DEVICE_TYPE, "state": self.state, "timestamp": datetime.now(timezone.utc).isoformat()}), qos=1)
    def run(self):
        self.client.connect_async(BROKER, PORT); self.client.loop_start()
        try:
            while not self.stopping.wait(5): self.publish()
        finally: self.client.loop_stop(); self.client.disconnect()

if __name__ == "__main__":
    device = DoorLock(); signal.signal(signal.SIGTERM, lambda *_: device.stopping.set()); device.run()
