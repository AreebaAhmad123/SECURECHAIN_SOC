"""Simple tamper detection helpers."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
from typing import Dict

def detect_chain_breaks(chain) -> bool:
    # returns True if any cryptographic break found
    return not chain.is_valid_chain()

def compare_anchor(anchor_block, edge_block_hash) -> bool:
    # anchor_block is a dict; compare stored hash to edge_block_hash
    stored = anchor_block.get("anchor", {}).get("edge_block_hash")
    return stored == edge_block_hash
