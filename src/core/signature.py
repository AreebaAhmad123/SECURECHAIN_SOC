"""HMAC signing utilities - FINAL WORKING VERSION"""
import hmac
import hashlib
import json
from typing import Dict

def _normalize_alert(alert: Dict) -> bytes:
    """Signature ke time signature field exclude karo - canonical JSON"""
    payload = {k: v for k, v in alert.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')

def sign_alert_hmac(secret_hex: str, alert: Dict) -> str:
    secret_bytes = bytes.fromhex(secret_hex)
    data = _normalize_alert(alert)
    return hmac.new(secret_bytes, data, hashlib.sha256).hexdigest()

def verify_alert_hmac(secret_hex: str, alert: Dict, provided_sig_hex: str) -> bool:
    try:
        secret_bytes = bytes.fromhex(secret_hex)
        expected = sign_alert_hmac(secret_hex, alert)  # signature exclude ho jayega
        return hmac.compare_digest(expected, provided_sig_hex)
    except:
        return False