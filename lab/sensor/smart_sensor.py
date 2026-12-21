import json
import random
import os
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt

BROKER = os.environ.get("MQTT_BROKER", "127.0.0.1")
PORT = int(os.environ.get("MQTT_PORT", "1883"))
TOPIC = "iot/sensor/data"
DEVICE_ID = "smart-sensor-01"


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code == 0:
        print(f"[CONNECTED] Connected to MQTT broker at {BROKER}:{PORT}")
    else:
        print(f"[ERROR] MQTT connection failed: {reason_code}")


def main():
    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=DEVICE_ID
    )
    client.on_connect = on_connect

    print("[INFO] Starting Smart Sensor...")
    client.connect(BROKER, PORT, 60)
    client.loop_start()

    try:
        while True:
            sensor_data = {
                "device_id": DEVICE_ID,
                "temperature": round(random.uniform(20.0, 30.0), 2),
                "humidity": round(random.uniform(35.0, 65.0), 2),
                "status": "online",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

            message = json.dumps(sensor_data)
            result = client.publish(TOPIC, message, qos=1)

            if result.rc == mqtt.MQTT_ERR_SUCCESS:
                print(f"[PUBLISHED] Topic: {TOPIC} | Data: {message}")
            else:
                print(f"[ERROR] Failed to publish: {result.rc}")

            time.sleep(5)

    except KeyboardInterrupt:
        print("\n[INFO] Stopping Smart Sensor...")

    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
