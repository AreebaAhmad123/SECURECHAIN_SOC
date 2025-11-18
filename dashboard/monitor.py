"""Simple CLI monitor to print the latest events and verification status."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)

from src.chains.edge_chain import EdgeChain
from src.chains.audit_chain import AuditChain
from src.chains.archive_chain import ArchiveChain
from src.chains.cross_chain_anchor import CrossChainAnchor

import time
import json

def print_chain_summary(chain):
    print(f"--- {chain.chain_name} ---")
    last = chain.get_last_block()
    print("Length:", len(chain.chain), "Last index:", last.index, "Hash:", last.hash)

def demo_monitor():
    # set up small pipeline and show a summary
    edge = EdgeChain("MonitorRegion")
    audit = AuditChain()
    archive = ArchiveChain()
    anchor = CrossChainAnchor(audit, archive)

    # simulate a stored alert
    alert = {"device_id": "demo", "timestamp": time.time(), "event_type": "test", "event_data": {}, "nonce": "m1"}
    block = edge.append_alert(alert)
    res = anchor.anchor(edge, block)
    print_chain_summary(edge)
    print_chain_summary(audit)
    print_chain_summary(archive)
    print("Anchor block summary:")
    print(json.dumps(res["anchor_block"], indent=2))
    print("Proof block summary:")
    print(json.dumps(res["proof_block"], indent=2))

if __name__ == "__main__":
    demo_monitor()
