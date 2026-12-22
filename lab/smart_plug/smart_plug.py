"""Simulated MQTT smart plug."""
import json, logging, os, signal, threading, hmac
from datetime import datetime, timezone
import paho.mqtt.client as mqtt
DEVICE_ID="smart-plug-01"; DEVICE_TYPE="smart_plug"; TOPIC=f"iot/smart-plug/{DEVICE_ID}/data"; COMMAND_TOPIC=f"iot/smart-plug/{DEVICE_ID}/command"
BROKER=os.getenv("MQTT_BROKER","127.0.0.1"); PORT=int(os.getenv("MQTT_PORT","1883")); INSECURE=os.getenv("ALLOW_UNAUTHENTICATED_COMMANDS","false").lower()=="true"; EXPECTED_TOKEN=os.getenv("DEVICE_COMMAND_TOKEN")
LOG=logging.getLogger("smart-plug")
class SmartPlug:
    def __init__(self, client=None):
        self.state="off"; self.client=client or mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id=DEVICE_ID); self.client.on_connect=self.connected; self.client.on_message=self.command; self.stopping=threading.Event()
    def connected(self,client,*_): client.subscribe(COMMAND_TOPIC)
    def command(self,_client,_userdata,message):
        try:
            value=json.loads(message.payload)
            if not isinstance(value,dict) or value.get("device_id")!=DEVICE_ID or value.get("command") not in ("on","off"): return
            if not INSECURE and (not EXPECTED_TOKEN or not isinstance(value.get("token"),str) or not hmac.compare_digest(value["token"],EXPECTED_TOKEN)): LOG.warning("Unauthenticated command rejected"); return
            self.state=value["command"]
        except (ValueError,UnicodeDecodeError,TypeError): LOG.warning("Invalid command rejected")
    def publish(self): self.client.publish(TOPIC,json.dumps({"device_id":DEVICE_ID,"device_type":DEVICE_TYPE,"state":self.state,"power_w":42.0 if self.state=="on" else 0.0,"timestamp":datetime.now(timezone.utc).isoformat()}),qos=1)
    def run(self):
        self.client.connect_async(BROKER,PORT); self.client.loop_start()
        try:
            while not self.stopping.wait(5): self.publish()
        finally: self.client.loop_stop(); self.client.disconnect()
if __name__=="__main__":
    device=SmartPlug(); signal.signal(signal.SIGTERM,lambda *_:device.stopping.set()); device.run()
