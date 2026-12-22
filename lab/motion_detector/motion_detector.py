"""Changing simulated occupancy and motion events."""
import json, logging, os, random, signal, threading
from datetime import datetime, timezone
import paho.mqtt.client as mqtt
DEVICE_ID="motion-detector-01"; DEVICE_TYPE="motion_detector"; TOPIC=f"iot/motion-detector/{DEVICE_ID}/data"
LOG=logging.getLogger("motion-detector")
BROKER=os.getenv("MQTT_BROKER","127.0.0.1"); PORT=int(os.getenv("MQTT_PORT","1883")); INTERVAL=max(1,float(os.getenv("EVENT_INTERVAL","5")))
class MotionDetector:
    def __init__(self, client=None, rng=None):
        self.client=client or mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID); self.rng=rng or random.Random(); self.stopping=threading.Event()
    def publish(self):
        motion=self.rng.choice((True,False)); event="presence_detected" if motion else "area_clear"
        try:
            self.client.publish(TOPIC,json.dumps({"device_id":DEVICE_ID,"device_type":DEVICE_TYPE,"motion_detected":motion,"occupancy":"occupied" if motion else "unoccupied","event":event,"timestamp":datetime.now(timezone.utc).isoformat()}),qos=1)
        except Exception:
            LOG.warning("Motion telemetry publish failed", exc_info=True)
    def run(self):
        self.client.connect_async(BROKER,PORT); self.client.loop_start()
        try:
            while not self.stopping.wait(INTERVAL): self.publish()
        finally: self.client.loop_stop(); self.client.disconnect()
if __name__=="__main__":
    device=MotionDetector(); signal.signal(signal.SIGTERM,lambda *_:device.stopping.set()); device.run()
