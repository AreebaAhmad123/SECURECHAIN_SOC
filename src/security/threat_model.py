"""High-level threat model notes (machine-readable summary)."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
THREATS = [
    {"id": "T1", "title": "Physical device capture", "impact": "High"},
    {"id": "T2", "title": "Private key theft", "impact": "High"},
    {"id": "T3", "title": "DoS/Spam alerts", "impact": "Medium"},
    {"id": "T4", "title": "Insider tampering", "impact": "High"},
    {"id": "T5", "title": "Privacy leakage", "impact": "Medium"},
]
