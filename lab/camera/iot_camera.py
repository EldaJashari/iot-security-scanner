
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone

HOST = "127.0.0.1"
PORT = 8080

CAMERA_INFO = {
    "device_id": "iot-camera-01",
    "device_name": "Simulated IoT Camera",
    "firmware_version": "1.0.0",
    "authentication_required": False
}


class CameraHandler(BaseHTTPRequestHandler):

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
                "device": "Simulated IoT Camera",
                "available_endpoints": [
                    "/",
                    "/status",
                    "/config",
                    "/snapshot"
                ]
            })

        elif self.path == "/status":
            self.send_json({
                "device_id": "iot-camera-01",
                "status": "online",
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

        elif self.path == "/config":
            self.send_json(CAMERA_INFO)

        elif self.path == "/snapshot":
            self.send_json({
                "device_id": "iot-camera-01",
                "snapshot": "simulated-camera-frame-001",
                "format": "simulated",
                "status": "available"
            })

        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Endpoint not found")


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), CameraHandler)

    print("[INFO] Starting simulated IoT Camera...")
    print(f"[INFO] Camera running at http://{HOST}:{PORT}")
    print("[INFO] Press CTRL+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Stopping IoT Camera...")
    finally:
        server.server_close()
