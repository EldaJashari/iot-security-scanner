
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone

HOST = "0.0.0.0"
PORT = 8081
MQTT_BROKER = os.environ.get("MQTT_BROKER", "mosquitto")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))

GATEWAY_INFO = {
    "device_id": "iot-gateway-01",
    "device_name": "Simulated IoT Gateway",
    "firmware_version": "1.0.0",
    "authentication_required": False,
    "mqtt_broker": MQTT_BROKER,
    "mqtt_port": MQTT_PORT
}

CONNECTED_DEVICES = [
    {
        "device_id": "smart-sensor-01",
        "device_type": "Smart Sensor",
        "protocol": "MQTT",
        "status": "online"
    },
    {
        "device_id": "iot-camera-01",
        "device_type": "IoT Camera",
        "protocol": "HTTP",
        "status": "online"
    }
]


class GatewayHandler(BaseHTTPRequestHandler):

    def send_json(self, data):
        response = json.dumps(data, indent=4).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()

        self.wfile.write(response)

    def do_GET(self):

        if self.path == "/":
            self.send_json({
                "device": "Simulated IoT Gateway",
                "available_endpoints": [
                    "/",
                    "/status",
                    "/devices",
                    "/config"
                ]
            })

        elif self.path == "/status":
            self.send_json({
                "device_id": "iot-gateway-01",
                "status": "online",
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

        elif self.path == "/devices":
            self.send_json({
                "gateway_id": "iot-gateway-01",
                "connected_devices": CONNECTED_DEVICES
            })

        elif self.path == "/config":
            self.send_json(GATEWAY_INFO)

        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Endpoint not found")


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), GatewayHandler)

    print("[INFO] Starting simulated IoT Gateway...")
    print(f"[INFO] Gateway running at http://{HOST}:{PORT}")
    print("[INFO] Press CTRL+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Stopping IoT Gateway...")
    finally:
        server.server_close()
