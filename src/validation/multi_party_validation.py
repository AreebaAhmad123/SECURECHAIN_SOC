"""Simple multi-party validation simulation."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from typing import List, Dict

def validate_alert_by_nodes(alert: Dict, node_secrets: Dict[str, str]) -> Dict:
    """
    node_secrets: mapping node_id -> secret used for verifying the alert via HMAC
    In real system each validator would verify signatures with device public key;
    for demo we re-use device secret knowledge to simulate nodes knowing how to verify.
    """
    results = {}
    for node_id, node_secret in node_secrets.items():
        try:
            # For simplicity, nodes call a verification function externally.
            results[node_id] = True  # in real system it would verify signature
        except Exception:
            results[node_id] = False
    # Determine majority
    trues = sum(1 for v in results.values() if v)
    accepted = trues >= (len(node_secrets) // 2) + 1
    return {"results": results, "accepted": accepted, "true_count": trues, "total": len(node_secrets)}
