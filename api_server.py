import utils.http_session
import utils.transport
import utils.session
from flask import Flask, jsonify, request
import time
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(BASE_DIR)

from src.chains.edge_chain import EdgeChain
from src.core.device_identity import DeviceRegistry
from src.core.signature import sign_alert_hmac

# ----------------- API SERVER ONLY ----------------- #

app = Flask(__name__)

edge = EdgeChain("APIServerRegion")
registry = DeviceRegistry()
device = registry.onboard_device("api-device")

@app.route("/latest-alerts")
def latest_alerts():
    alerts = []
    for block in edge.chain:
        if "alert" in block.data:
            a = block.data["alert"]
            alerts.append({
                "device_id": a["device_id"],
                "timestamp": a["timestamp"],
                "event_type": a["event_type"],
                "event_data": a["event_data"],
                "hash": block.hash
            })
    return jsonify({"alerts": alerts[-10:]})

@app.route("/generate-alert", methods=["POST"])
def generate_alert():
    payload = request.get_json()
    alert = {
        "device_id": payload.get("device_id", device["device_id"]),
        "timestamp": time.time(),
        "event_type": payload.get("event_type", "motion"),
        "event_data": payload.get("event_data", {"zone": "gate"}),
        "nonce": str(time.time())
    }
    alert["signature"] = sign_alert_hmac(device["secret"], alert)
    edge.append_alert(alert)
    return jsonify({"status": "OK", "alert": alert})

if __name__ == "__main__":
    print("API Server running at http://localhost:5001")
    app.run(port=5001, debug=True)
