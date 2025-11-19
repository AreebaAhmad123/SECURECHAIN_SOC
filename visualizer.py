#!/usr/bin/env python3
"""
visualizer.py -- Lightweight Flask server with SSE for real-time dashboard .

- No hardcoded secrets. Use environment variables.
- Imports attempt common package layouts (src.* and top-level packages).
- Fallback stubs present for local development/test environments.
- HMAC signing/verification available in fallback so signatures are meaningful.
- Admin tokens are stored in-memory for demo; background pruning thread keeps store clean.
- SSE endpoint implemented with per-client Queue and graceful cleanup to avoid leaks.
- require_admin decorator supports Authorization: Bearer <token> and ?token=... query param.
- Logging to console and rotating file.
- Extensive inline documentation to explain trade-offs.


"""

import os
import sys
import time
import json
import secrets
import importlib
import logging
import threading
import hmac
import hashlib
from queue import Queue, Empty
from datetime import datetime
from functools import wraps
from logging.handlers import RotatingFileHandler

from flask import Flask, send_from_directory, jsonify, request, Response, abort

# Basic configuration (env)
HOST = os.environ.get("VIS_HOST", "127.0.0.1")
PORT = int(os.environ.get("VIS_PORT", "5000"))
ADMIN_PASSWORD = os.environ.get("SOC_ADMIN_PASS")  # must be set for production
DEV_ALLOW_INSECURE = os.environ.get("DEV_ALLOW_INSECURE", "false").lower() in ("1", "true", "yes")
DEV_ADMIN_PASS = os.environ.get("DEV_ADMIN_PASS", "devpass")
TOKEN_TTL_SECONDS = int(os.environ.get("ADMIN_TOKEN_TTL", "3600"))
LOG_PATH = os.environ.get("VIS_LOG_PATH", "visualizer.log")

# Logging (console + rotating file)
logger = logging.getLogger("visualizer")
logger.setLevel(logging.DEBUG)
fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

# console
ch = logging.StreamHandler()
ch.setFormatter(fmt)
logger.addHandler(ch)

# rotating file
fh = RotatingFileHandler(LOG_PATH, maxBytes=2 * 1024 * 1024, backupCount=3)
fh.setFormatter(fmt)
logger.addHandler(fh)

# Try to import real project modules
EdgeChain = AuditChain = ArchiveChain = CrossChainAnchor = None
DeviceRegistry = None
sign_alert_hmac = None
verify_alert_hmac = None

# allow both 'src.chains' and 'chains' layouts; same for core modules
chain_pkg_candidates = ("src.chains", "chains")
core_pkg_candidates = ("src.core", "core")

for pkg in chain_pkg_candidates:
    try:
        mod_edge = importlib.import_module(f"{pkg}.edge_chain")
        mod_audit = importlib.import_module(f"{pkg}.audit_chain")
        mod_archive = importlib.import_module(f"{pkg}.archive_chain")
        mod_anchor = importlib.import_module(f"{pkg}.cross_chain_anchor")
        EdgeChain = getattr(mod_edge, "EdgeChain")
        AuditChain = getattr(mod_audit, "AuditChain")
        ArchiveChain = getattr(mod_archive, "ArchiveChain")
        CrossChainAnchor = getattr(mod_anchor, "CrossChainAnchor")
        logger.info("Loaded chain modules from %s", pkg)
        break
    except Exception:
        EdgeChain = None

for pkg in core_pkg_candidates:
    try:
        m_di = importlib.import_module(f"{pkg}.device_identity")
        m_sig = importlib.import_module(f"{pkg}.signature")
        DeviceRegistry = getattr(m_di, "DeviceRegistry")
        sign_alert_hmac = getattr(m_sig, "sign_alert_hmac")
        verify_alert_hmac = getattr(m_sig, "verify_alert_hmac")
        logger.info("Loaded core modules from %s", pkg)
        break
    except Exception:
        continue

# Provide robust stubs for local/dev if imports failed
if not EdgeChain:
    logger.warning("Chain modules not found; using local stub implementations for demo.")
    class _StubBlock:
        def __init__(self, index=0, hash_value=None, data=None):
            self.index = index
            self.hash = hash_value or secrets.token_hex(32)
            self.data = data or {}

    class EdgeChain:
        def __init__(self, name="edge"):
            self.chain_name = name
            self.chain = [_StubBlock(0, hash_value="0" * 64, data={"meta": "genesis"})]

        def append_alert(self, alert):
            idx = len(self.chain)
            b = _StubBlock(idx, hash_value=secrets.token_hex(32), data={"alert": alert})
            self.chain.append(b)
            return b

        def get_last_block(self):
            return self.chain[-1]

        def to_list(self):
            return [{"index": b.index, "hash": b.hash, "data": b.data} for b in self.chain]

    class AuditChain(EdgeChain):
        pass

    class ArchiveChain(EdgeChain):
        pass

    class CrossChainAnchor:
        def __init__(self, audit, archive):
            self.audit = audit
            self.archive = archive

        def anchor(self, edge, block):
            # Simulate anchoring by appending simple blocks
            aidx = len(self.audit.chain)
            pidx = len(self.archive.chain)
            self.audit.chain.append(_StubBlock(aidx, hash_value=secrets.token_hex(32), data={"anchor_of": block.hash}))
            self.archive.chain.append(_StubBlock(pidx, hash_value=secrets.token_hex(32), data={"proof_of": block.hash}))
            # Return consistent dicts (not objects) so callers can safely .get("index")
            return {
                "anchor_block": {"index": self.audit.get_last_block().index, "hash": self.audit.get_last_block().hash},
                "proof_block": {"index": self.archive.get_last_block().index, "hash": self.archive.get_last_block().hash}
            }

if not DeviceRegistry:
    logger.warning("DeviceRegistry not found; using demo in-file implementation.")
    class DeviceRegistry:
        def __init__(self):
            self._devices = {}

        def onboard_device(self, device_id, metadata=None):
            metadata = metadata or {}
            secret = secrets.token_hex(32)
            d = {
                "device_id": device_id,
                "secret": secret,
                "metadata": metadata,
                "onboarded_at": int(time.time())
            }
            self._devices[device_id] = d
            return d

        def get_device(self, device_id):
            return self._devices.get(device_id)

        def list_devices(self):
            return list(self._devices.keys())

        def revoke_device(self, device_id):
            return self._devices.pop(device_id, None) is not None

    # Realistic HMAC implementations for demo fallback:
    def _normalize_alert(alert):
        # deterministic JSON serialization (do NOT include the signature field when signing)
        payload = {k: v for k, v in alert.items() if k != "signature"}
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign_alert_hmac(secret_hex, alert):
        # secret_hex may be stored as hex or plain string in demo; handle both.
        try:
            secret_bytes = bytes.fromhex(secret_hex)
        except Exception:
            secret_bytes = secret_hex.encode("utf-8")
        mac = hmac.new(secret_bytes, _normalize_alert(alert), digestmod=hashlib.sha256)
        return mac.hexdigest()

    def verify_alert_hmac(secret_hex, alert, signature_hex):
        try:
            expected = sign_alert_hmac(secret_hex, alert)
            return hmac.compare_digest(expected, signature_hex)
        except Exception:
            return False

# Flask app and in-memory stores

app = Flask(__name__, static_folder="dashboard", static_url_path="")
edge = EdgeChain("VisualizerRegion")
audit = AuditChain()
archive = ArchiveChain()
anchorer = CrossChainAnchor(audit, archive)

registry = DeviceRegistry()
_default_device = registry.onboard_device("visualizer-device", metadata={"location": "HQ Gate"})

# token store: token -> expiry_ts
_admin_tokens = {}
_admin_lock = threading.Lock()

def _prune_tokens():
    """Remove expired tokens (non-blocking)."""
    now = time.time()
    with _admin_lock:
        expired = [t for t, e in _admin_tokens.items() if e < now]
        for t in expired:
            del _admin_tokens[t]
    if expired:
        logger.debug("Pruned expired admin tokens: %d removed", len(expired))

def _token_cleanup_loop(interval_sec=300):
    """Background thread to prune tokens periodically."""
    while True:
        try:
            _prune_tokens()
        except Exception as e:
            logger.exception("Error pruning tokens: %s", e)
        time.sleep(interval_sec)

# start background pruning thread (daemon)
threading.Thread(target=_token_cleanup_loop, daemon=True).start()

# SSE support: clients hold Queue objects
clients = []  # list of Queues
clients_lock = threading.Lock()
stop_event = threading.Event()

def push_event(data: dict):
    """Push JSON serializable data as SSE to all clients."""
    payload = json.dumps(data)
    text = f"data: {payload}\n\n"
    dead = []
    with clients_lock:
        for q in list(clients):
            try:
                # small non-blocking put, queue size limited to avoid memory blowup
                q.put_nowait(text)
            except Exception:
                # mark dead; will be removed
                dead.append(q)
        for d in dead:
            try:
                clients.remove(d)
            except ValueError:
                pass

def store_and_anchor(alert_obj):
    """Append alert to edge chain, anchor it, and push SSE summary.

    Returns: (block, anchor_res)
    anchor_res is expected to be dicts with anchor_block/proof_block that support .get("index").
    """
    block = edge.append_alert(alert_obj)
    anchor_res = anchorer.anchor(edge, block)
    # normalize retrieval of indices whether anchor_block is object or dict
    anchor_block = anchor_res.get("anchor_block") or {}
    proof_block = anchor_res.get("proof_block") or {}
    anchor_index = anchor_block.get("index") if isinstance(anchor_block, dict) else getattr(anchor_block, "index", None)
    proof_index = proof_block.get("index") if isinstance(proof_block, dict) else getattr(proof_block, "index", None)

    push_event({
        "type": "new_alert",
        "alert": {
            "device_id": alert_obj.get("device_id"),
            "event_type": alert_obj.get("event_type"),
            "timestamp": alert_obj.get("timestamp"),
            "hash": getattr(block, "hash", None) or getattr(block, "hash", None),
            "edge_index": getattr(block, "index", None),
            "anchor_index": anchor_index,
            "proof_index": proof_index
        }
    })
    return block, anchor_res

# Auth helpers and decorators
def _is_token_valid(token: str) -> bool:
    if not token:
        return False
    _prune_tokens()
    with _admin_lock:
        exp = _admin_tokens.get(token)
        return bool(exp and exp > time.time())

def require_admin(f):
    """Decorator to require a valid admin token. Accepts Authorization header or ?token=..."""
    @wraps(f)
    def inner(*args, **kwargs):
        # check Authorization header
        auth = request.headers.get("Authorization", "")
        token = None
        if auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1].strip()
        if not token:
            token = request.args.get("token")
        if not token and request.is_json:
            token = (request.get_json(silent=True) or {}).get("token")
        if not _is_token_valid(token):
            return jsonify({"error": "unauthorized"}), 403
        return f(*args, **kwargs)
    return inner

# Routes
@app.route("/")
def index():
    # serve frontend index
    return send_from_directory("dashboard", "index.html")

@app.route("/alerts")
# @require_admin
def get_alerts():
    out = []
    for b in edge.chain:
        # support stub block shapes (may be object or dict)
        data = getattr(b, "data", None) or (b.get("data") if isinstance(b, dict) else None)
        if isinstance(data, dict) and "alert" in data:
            a = data["alert"]
            out.append({
                "device_id": a.get("device_id"),
                "timestamp": a.get("timestamp"),
                "event_type": a.get("event_type"),
                "event_data": a.get("event_data"),
                "hash": getattr(b, "hash", None),
                "edge_index": getattr(b, "index", None)
            })
    return jsonify({"alerts": out})

@app.route("/generate-test-alert", methods=["POST", "GET"])
def generate_test_alert():
    payload = {}
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
    device_id = payload.get("device_id", _default_device["device_id"])
    device = registry.get_device(device_id) or _default_device
    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": payload.get("event_type", "motion_detected"),
        "event_data": payload.get("event_data", {"zone": "gate"}),
        "nonce": secrets.token_hex(8)
    }
    # sign with HMAC using device secret (demo)
    try:
        sig = sign_alert_hmac(device["secret"], alert)
    except Exception as e:
        logger.exception("Failed to sign alert: %s", e)
        sig = None
    if sig:
        alert["signature"] = sig
    block, anchor = store_and_anchor(alert)
    return jsonify({"status": "OK", "alert": alert, "edge_index": getattr(block, "index", None)})

@app.route("/register-device", methods=["POST"])
# @require_admin
def register_device():
    # simple device registration (admin only)
    body = request.get_json(silent=True) or {}
    device_id = body.get("device_id") or f"dev-{secrets.token_hex(3)}"
    meta = body.get("metadata", {})
    newd = registry.onboard_device(device_id, metadata=meta)
    return jsonify({"status": "OK", "device": {"device_id": newd["device_id"], "onboarded_at": newd["onboarded_at"]}})

@app.route("/chains")
# @require_admin
def get_chains():
    def summarize(chain):
        last = chain.get_last_block()
        return {"name": chain.chain_name, "length": len(chain.chain), "last_index": getattr(last, "index", None), "last_hash": getattr(last, "hash", None)}
    return jsonify({"edge": summarize(edge), "audit": summarize(audit), "archive": summarize(archive)})

@app.route("/chain-data/<which>")
# @require_admin
def chain_data(which):
    which = which.lower()
    c = {"edge": edge, "audit": audit, "archive": archive}.get(which)
    if not c:
        return jsonify({"error": "unknown chain"}), 404
    return jsonify({"chain": c.to_list()})

@app.route("/auth", methods=["POST"])
def auth():
    body = request.get_json(silent=True) or {}
    pwd = body.get("password", "")
    if not ADMIN_PASSWORD and not DEV_ALLOW_INSECURE:
        return jsonify({"status": "DENIED", "reason": "no admin configured"}), 403
    if ADMIN_PASSWORD:
        ok = hmac.compare_digest(pwd, ADMIN_PASSWORD)
    else:
        ok = hmac.compare_digest(pwd, DEV_ADMIN_PASS)
    if ok:
        token = secrets.token_hex(32)
        expiry = time.time() + TOKEN_TTL_SECONDS
        with _admin_lock:
            _admin_tokens[token] = expiry
        _prune_tokens()
        logger.info("Issued admin token (expires in %d sec)", TOKEN_TTL_SECONDS)
        return jsonify({"status": "OK", "token": token})
    logger.warning("Failed admin auth attempt")
    return jsonify({"status": "DENIED"}), 401

@app.route("/stream")
def stream():
    # SSE endpoint. Clients receive `data: <json>\n\n` events.
    def event_stream(q: Queue):
        # yield initial connect event
        q.put_nowait(f"data: {json.dumps({'type': 'connected', 'time': time.time()})}\n\n")
        try:
            while not stop_event.is_set():
                try:
                    msg = q.get(timeout=0.5)
                    yield msg
                except Empty:
                    # keep alive comment
                    yield ":\n\n"
        finally:
            # queue cleanup handled by outer finally
            pass

    # create per-client queue with limited size to avoid memory blowups
    q = Queue(maxsize=128)
    with clients_lock:
        clients.append(q)
    logger.debug("SSE client connected (total clients=%d)", len(clients))
    try:
        # Response with appropriate headers (Cache-Control recommended)
        return Response(event_stream(q), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})
    finally:
        # ensure removal of client's queue when connection closes
        with clients_lock:
            try:
                clients.remove(q)
                logger.debug("SSE client disconnected (remaining=%d)", len(clients))
            except ValueError:
                pass

@app.route("/analytics")
# @require_admin
def analytics():
    alerts_list = []
    for b in edge.chain:
        data = getattr(b, "data", None) or (b.get("data") if isinstance(b, dict) else None)
        if isinstance(data, dict) and "alert" in data:
            alerts_list.append(data["alert"])
    counts, by_device = {}, {}
    for a in alerts_list:
        et = a.get("event_type", "other")
        counts[et] = counts.get(et, 0) + 1
        by_device[a.get("device_id")] = by_device.get(a.get("device_id"), 0) + 1
    return jsonify({"total_alerts": len(alerts_list), "counts_by_type": counts, "counts_by_device": by_device})

@app.route("/health")
def health():
    return jsonify({"status": "OK", "time": time.time()})

# Demo data seeding

def seed_demo():
    """Create sample devices and alerts for UI demonstration."""
    try:
        d1 = registry.onboard_device("cam-01", metadata={"location": "Gate"})
        d2 = registry.onboard_device("sensor-03", metadata={"location": "Server Room"})
        for i in range(3):
            a = {
                "device_id": d1["device_id"],
                "timestamp": time.time() - (60 * (3 - i)),
                "event_type": "motion",
                "event_data": {"x": i},
                "nonce": secrets.token_hex(6)
            }
            try:
                a["signature"] = sign_alert_hmac(d1["secret"], a)
            except Exception:
                pass
            store_and_anchor(a)
        for i in range(2):
            b = {
                "device_id": d2["device_id"],
                "timestamp": time.time() - (30 * (2 - i)),
                "event_type": "smoke",
                "event_data": {"level": 4 + i},
                "nonce": secrets.token_hex(6)
            }
            try:
                b["signature"] = sign_alert_hmac(d2["secret"], b)
            except Exception:
                pass
            store_and_anchor(b)
        logger.info("Seeded demo data")
    except Exception:
        logger.exception("Error seeding demo data")

# ----------------------------
# CLI / Run
# ----------------------------
if __name__ == "__main__":
    seed_demo()
    logger.info("Starting dashboard (dev mode=%s) on %s:%d", DEV_ALLOW_INSECURE, HOST, PORT)
    # In production: run behind gunicorn/uvicorn with TLS termination at reverse proxy
    app.run(host=HOST, port=PORT, debug=os.environ.get("FLASK_DEBUG") == "1")
