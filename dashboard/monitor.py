"""Live Blockchain Monitor — dashboard ke saath sync (REAL DATA)"""
import sys
import os
import time
import json
import requests

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)

# Dashboard ke saath communicate karne ke liye
BASE_URL = "http://127.0.0.1:5000"

# Token auto fetch (dev mode mein devpass se)
def get_token():
    try:
        r = requests.post(f"{BASE_URL}/auth", json={"password": "devpass"})
        if r.ok:
            return r.json().get("token")
    except:
        pass
    return None

token = get_token()
headers = {"Authorization": f"Bearer {token}"} if token else {}

def print_chain_summary(name, data):
    print(f"--- {name} ---")
    length = data.get("length", 0)
    last_index = data.get("last_index", 0)
    last_hash = data.get("last_hash", "N/A")
    print(f"Blocks: {length}")
    print(f"Last Index: #{last_index}")
    print(f"Last Hash: {last_hash[:64]}")
    print()

print("SecureChain LIVE MONITOR (synced with dashboard)")
print("Dashboard alerts yahan bhi dikhege!")
print("Press Ctrl+C to stop\n")

# First time load
try:
    edge = requests.get(f"{BASE_URL}/chains", headers=headers).json()["edge"]
    audit = requests.get(f"{BASE_URL}/chains", headers=headers).json()["audit"]
    archive = requests.get(f"{BASE_URL}/chains", headers=headers).json()["archive"]
except:
    print("Initial load failed — dashboard shayad band hai?")
    sys.exit()

last_edge = edge["length"]

try:
    while True:
        print("\033c", end="")  # Clear screen
        print("🔴 LIVE BLOCKCHAIN MONITOR - SecureChain SOC")
        print(f"Time: {time.strftime('%H:%M:%S')} | Dashboard ke saath synced\n")

        # Fresh data fetch
        try:
            chains = requests.get(f"{BASE_URL}/chains", headers=headers).json()
            edge_data = chains["edge"]
            audit_data = chains["audit"]
            archive_data = chains["archive"]

            print_chain_summary("EdgeChain", edge_data)
            print_chain_summary("AuditChain", audit_data)
            print_chain_summary("ArchiveChain", archive_data)

            # Agar naya alert aaya to highlight
            if edge_data["length"] > last_edge:
                print("NEW ALERT DETECTED & ANCHORED!")
                last_edge = edge_data["length"]
        except:
            print("Connection lost — dashboard band ho gaya?")

        print("Waiting for new alerts...")
        time.sleep(3)
except KeyboardInterrupt:
    print("\n\nMonitor stopped. Bye bhen!")