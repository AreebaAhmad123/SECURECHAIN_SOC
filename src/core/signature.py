"""Lightweight HMAC-based signing utilities for demo."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import hmac
import hashlib
import json
from typing import Dict

def sign_alert_hmac(secret_hex: str, alert: Dict) -> str:
    """
    Sign alert using HMAC-SHA256 (hex secret).
    NOTE: This is symmetric signing for demo only.
    """
    secret = bytes.fromhex(secret_hex)
    data = json.dumps(alert, sort_keys=True).encode()
    sig = hmac.new(secret, data, digestmod=hashlib.sha256).hexdigest()
    return sig

def verify_alert_hmac(secret_hex: str, alert: Dict, signature_hex: str) -> bool:
    expected = sign_alert_hmac(secret_hex, alert)
    # Use hmac.compare_digest to avoid timing attacks
    return hmac.compare_digest(expected, signature_hex)
