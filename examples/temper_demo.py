# Dashboard chala ke 3 alerts generate 
# Phir ye run
from src.chains.edge_chain import EdgeChain
import pickle

# Load current chain
with open("edge_chain.pkl", "rb") as f:  # pehle chain save karna padega
    edge = pickle.load(f)

print("Original hash:", edge.get_last_block().hash)

# Tamper karo
edge.chain[-1].data["alert"]["event_type"] = "HACKED BY ATTACKER!!!"

print("Tampered hash:", edge.get_last_block().hash)
print("Tampering detected:", not edge.is_valid_chain())