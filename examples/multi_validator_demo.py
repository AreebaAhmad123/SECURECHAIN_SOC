"""Demo of multi-validator acceptance simulation."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from src.core.device_identity import DeviceRegistry
from src.core.signature import sign_alert_hmac
from src.chains.edge_chain import EdgeChain
from src.validation.multi_party_validation import validate_alert_by_nodes

import time

def run_multi_validator_demo():
    registry = DeviceRegistry()
    device = registry.onboard_device("device-002", {"location": "Warehouse-7"})
    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": "intrusion",
        "event_data": {"zone": "door-2"},
        "nonce": "n2"
    }
    sig = sign_alert_hmac(device["secret"], alert)
    alert_signed = {**alert, "signature": sig}

    # Setup a simulated node secrets mapping (for demo nodes)
    node_secrets = {
        "node-A": "node-secret-1",
        "node-B": "node-secret-2",
        "node-C": "node-secret-3",
    }
    # Validation (in this demo all nodes accept)
    result = validate_alert_by_nodes(alert_signed, node_secrets)
    print("Validation result:", result)

    # If accepted -> append to edge chain
    if result["accepted"]:
        edge = EdgeChain(region_id="R2")
        block = edge.append_alert(alert_signed)
        print("Alert stored at EdgeChain index:", block.index)
    else:
        print("Alert rejected by validators.")

if __name__ == "__main__":
    run_multi_validator_demo()
