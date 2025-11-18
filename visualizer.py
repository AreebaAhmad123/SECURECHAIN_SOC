# visualizer.py
# Lightweight Flask server with SSE for real-time dashboard
from flask import Flask, send_from_directory, jsonify, request, Response
import os, sys, time, json, secrets
from threading import Event

# ensure project root is on path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(BASE_DIR)

# import demo blockchain modules
from src.chains.edge_chain import EdgeChain
from src.chains.audit_chain import AuditChain
from src.chains.archive_chain import ArchiveChain
from src.chains.cross_chain_anchor import CrossChainAnchor
from src.core.device_identity import DeviceRegistry
from src.core.signature import sign_alert_hmac, verify_alert_hmac

app = Flask(__name__, static_folder="dashboard", static_url_path="")

# in-memory components
edge = EdgeChain("VisualizerRegion")
audit = AuditChain()
archive = ArchiveChain()
anchorer = CrossChainAnchor(audit, archive)

registry = DeviceRegistry()
# onboard a default device
_default_device = registry.onboard_device("visualizer-device", metadata={"location": "HQ Gate"})

# simple admin token (in-memory). Change this for security if needed
ADMIN_PASSWORD = os.environ.get("SOC_ADMIN_PASS", "adminpass")
_admin_tokens = set()

# SSE support: simple publisher model (push events to connected clients)
clients = []
stop_event = Event()

def push_event(data: dict):
    """Send event to all SSE clients (data is dict)."""
    text = f"data: {json.dumps(data)}\n\n"
    # iterate over copy to avoid mutation issues
    for q in list(clients):
        try:
            q.put(text)
        except Exception:
            try:
                clients.remove(q)
            except Exception:
                pass

# helper to append alert -> anchor -> notify
def store_and_anchor(alert_obj):
    # append to edge chain
    block = edge.append_alert(alert_obj)
    # anchor to audit and archive
    anchor_res = anchorer.anchor(edge, block)
    # push SSE event with summary
    push_event({
        "type": "new_alert",
        "alert": {
            "device_id": alert_obj.get("device_id"),
            "event_type": alert_obj.get("event_type"),
            "timestamp": alert_obj.get("timestamp"),
            "hash": block.hash,
            "edge_index": block.index,
            "anchor_index": anchor_res["anchor_block"]["index"],
            "proof_index": anchor_res["proof_block"]["index"]
        }
    })
    return block, anchor_res

# ----------------- ROUTES ----------------- #

@app.route("/")
def index():
    # serve dashboard UI
    return send_from_directory("dashboard", "index.html")

@app.route("/alerts")
def get_alerts():
    out = []
    for b in edge.chain:
        if "alert" in b.data:
            a = b.data["alert"]
            out.append({
                "device_id": a.get("device_id"),
                "timestamp": a.get("timestamp"),
                "event_type": a.get("event_type"),
                "event_data": a.get("event_data"),
                "hash": b.hash,
                "edge_index": b.index
            })
    return jsonify({"alerts": out})

@app.route("/generate-test-alert", methods=["POST", "GET"])
def generate_test_alert():
    # lightweight API to generate an alert (GET for quick manual, POST for form)
    payload = request.get_json() or {}
    device_id = payload.get("device_id", _default_device["device_id"])
    device = registry.get_device(device_id) or _default_device
    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": payload.get("event_type", "motion_detected"),
        "event_data": payload.get("event_data", {"zone": "gate"}),
        "nonce": str(time.time())
    }
    alert["signature"] = sign_alert_hmac(device["secret"], alert)
    block, anchor = store_and_anchor(alert)
    return jsonify({"status": "OK", "alert": alert, "edge_index": block.index})

@app.route("/register-device", methods=["POST"])
def register_device():
    # simple device registration (no auth for demo)
    body = request.get_json() or {}
    device_id = body.get("device_id") or f"dev-{secrets.token_hex(3)}"
    meta = body.get("metadata", {})
    newd = registry.onboard_device(device_id, metadata=meta)
    return jsonify({"status": "OK", "device": {"device_id": newd["device_id"], "onboarded_at": newd["onboarded_at"]}})

@app.route("/chains")
def get_chains():
    # return short summaries for visualizer
    def summarize(chain):
        last = chain.get_last_block()
        return {"name": chain.chain_name, "length": len(chain.chain), "last_index": last.index, "last_hash": last.hash}
    return jsonify({"edge": summarize(edge), "audit": summarize(audit), "archive": summarize(archive)})

@app.route("/chain-data/<which>")
def chain_data(which):
    which = which.lower()
    c = {"edge": edge, "audit": audit, "archive": archive}.get(which)
    if not c:
        return jsonify({"error": "unknown chain"}), 404
    return jsonify({"chain": c.to_list()})

# admin auth (very small token-based)
@app.route("/auth", methods=["POST"])
def auth():
    body = request.get_json() or {}
    pwd = body.get("password", "")
    if pwd == ADMIN_PASSWORD:
        token = secrets.token_hex(16)
        _admin_tokens.add(token)
        return jsonify({"status": "OK", "token": token})
    return jsonify({"status": "DENIED"}), 401

# SSE endpoint
@app.route("/stream")
def stream():
    def event_stream():
        from queue import Queue, Empty
        q = Queue()
        clients.append(q)
        try:
            # send welcome
            q.put(f"data: {json.dumps({'type':'connected','time':time.time()})}\n\n")
            while True:
                try:
                    msg = q.get(timeout=0.5)
                    yield msg
                except Empty:
                    # keep connection alive
                    yield ":\n\n"
                if stop_event.is_set():
                    break
        finally:
            try:
                clients.remove(q)
            except Exception:
                pass
    return Response(event_stream(), mimetype="text/event-stream")

@app.route("/analytics")
def analytics():
    # compute simple analytics from in-memory alerts
    alerts_list = []
    for b in edge.chain:
        if "alert" in b.data:
            a = b.data["alert"]
            alerts_list.append(a)
    # counts by event type
    counts = {}
    by_device = {}
    for a in alerts_list:
        et = a.get("event_type", "other")
        counts[et] = counts.get(et, 0) + 1
        by_device[a.get("device_id")] = by_device.get(a.get("device_id"), 0) + 1
    return jsonify({
        "total_alerts": len(alerts_list),
        "counts_by_type": counts,
        "counts_by_device": by_device
    })

# simple health check
@app.route("/health")
def health():
    return jsonify({"status": "OK", "time": time.time()})

# small helper to pre-populate demo devices and alerts for nicer UI
def seed_demo():
    # add a couple devices
    d1 = registry.onboard_device("cam-01", metadata={"location": "Gate"})
    d2 = registry.onboard_device("sensor-03", metadata={"location": "Server Room"})
    # create a few alerts
    for i in range(3):
        a = {
            "device_id": d1["device_id"],
            "timestamp": time.time() - (60 * (3 - i)),
            "event_type": "motion",
            "event_data": {"x": i},
            "nonce": str(time.time()) + str(i)
        }
        a["signature"] = sign_alert_hmac(d1["secret"], a)
        store_and_anchor(a)
    for i in range(2):
        b = {
            "device_id": d2["device_id"],
            "timestamp": time.time() - (30 * (2 - i)),
            "event_type": "smoke",
            "event_data": {"level": 4 + i},
            "nonce": str(time.time()) + str(i)
        }
        b["signature"] = sign_alert_hmac(d2["secret"], b)
        store_and_anchor(b)

if __name__ == "__main__":
    seed_demo()
    print("Dashboard running at http://localhost:5000")
    app.run(port=5000, debug=True)
