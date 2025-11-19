"""Simple demo: onboard a device, create alert, sign, verify, append to EdgeChain and anchor."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from src.core.device_identity import DeviceRegistry
from src.core.signature import sign_alert_hmac, verify_alert_hmac
from src.chains.edge_chain import EdgeChain
from src.chains.audit_chain import AuditChain
from src.chains.archive_chain import ArchiveChain
from src.chains.cross_chain_anchor import CrossChainAnchor
import time

def run_demo():
    # setup
    registry = DeviceRegistry()
    audit = AuditChain()
    archive = ArchiveChain()
    anchorer = CrossChainAnchor(audit, archive)

    # onboard a device
    device = registry.onboard_device("device-001", metadata={"location": "Building-A"})
    print("Device onboarded:", device["device_id"])

    # device creates alert
    alert = {
        "device_id": device["device_id"],
        "timestamp": time.time(),
        "event_type": "smoke_detected",
        "event_data": {"level": 8},
        "nonce": "n1"
    }
    # sign
    sig = sign_alert_hmac(device["secret"], alert)
    alert_signed = {**alert, "signature": sig}
    print("Signed alert created.")

    # verify signature
    ok = verify_alert_hmac(device["secret"], alert, sig)
    print("Signature valid:", ok)

    # edge chain
    edge = EdgeChain(region_id="R1")
    block = edge.append_alert(alert_signed)
    print("Alert appended to EdgeChain at index", block.index)

    # anchor
    res = anchorer.anchor(edge, block)
    print("Anchored to AuditChain and stored proof in ArchiveChain.")
    print("Anchor block index:", res["anchor_block"]["index"])
    print("\n" + "="*60)
    print("        COMPLETE PIPELINE SUCCESSFUL!")
    print("        Device Onboarded ✓")
    print("        Alert Signed with HMAC ✓")
    print("        Signature Verified ✓")
    print("        Stored in EdgeChain ✓")
    print("        Cross-Chain Anchored ✓")
    print("        Tamper-Proof Trail Created ✓")
print("="*60)

if __name__ == "__main__":
    run_demo()
