"""Device identity manager (simulation)."""
import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import secrets
import time
from typing import Dict

class DeviceRegistry:
    def __init__(self):
        # device_id -> metadata (including secret key for HMAC demo)
        self.devices: Dict[str, Dict] = {}

    def onboard_device(self, device_id: str, metadata: Dict = None) -> Dict:
        if metadata is None:
            metadata = {}
        # For demo we create a symmetric secret for HMAC signing.
        secret = secrets.token_hex(32)
        device = {
            "device_id": device_id,
            "secret": secret,
            "onboarded_at": time.time(),
            "metadata": metadata
        }
        self.devices[device_id] = device
        return device

    def get_device(self, device_id: str) -> Dict:
        return self.devices.get(device_id)

    def list_devices(self):
        return list(self.devices.keys())

    def revoke_device(self, device_id: str):
        if device_id in self.devices:
            del self.devices[device_id]
            return True
        return False
