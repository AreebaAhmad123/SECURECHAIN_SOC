import sys, os, time
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)

from src.core.device_identity import DeviceRegistry
from src.core.signature import sign_alert_hmac
from src.chains.edge_chain import EdgeChain
from src.validation.multi_party_validation import validate_alert_by_nodes

def demo():
    registry = DeviceRegistry()
    device = registry.onboard_device("cam-gate-01")

    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": "intruder",
        "event_data": {"zone": "main-gate"},
        "nonce": "final-test"
    }

    # Sign (signature field abhi nahi hai)
    signature = sign_alert_hmac(device["secret"], alert)
    # signature = "fake_signature_1234567890_tampered_attack"  # galat signature
    alert_signed = {**alert, "signature": signature}

    # Validators ko real secret de do
    validators = {
        "Node-A": device["secret"],
        "Node-B": device["secret"],
        "Node-C": device["secret"]
        
    }

    result = validate_alert_by_nodes(alert_signed, validators)
    print("Validation Result:", result)

    if result["accepted"]:
        edge = EdgeChain("Demo")
        block = edge.append_alert(alert_signed)
        print(f"\nSUCCESS! Alert accepted by {result['true_count']}/3 validators")
        print(f"Stored in blockchain at block #{block.index}")
    else:
        print("\nREJECTED!")

if __name__ == "__main__":
    print("SECURECHAIN MULTI-VALIDATOR DEMO - FINAL")
    print("="*55)
    demo()
    print("="*55)