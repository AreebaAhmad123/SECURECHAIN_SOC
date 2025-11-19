# # """Device identity manager (simulation)."""
# # import sys, os
# # BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# # sys.path.append(BASE_DIR)
# # import secrets
# # import time
# # from typing import Dict

# # class DeviceRegistry:
# #     def __init__(self):
# #         # device_id -> metadata (including secret key for HMAC demo)
# #         self.devices: Dict[str, Dict] = {}

# #     def onboard_device(self, device_id: str, metadata: Dict = None) -> Dict:
# #         if metadata is None:
# #             metadata = {}
# #         # For demo we create a symmetric secret for HMAC signing.
# #         secret = secrets.token_hex(32)
# #         device = {
# #             "device_id": device_id,
# #             "secret": secret,
# #             "onboarded_at": time.time(),
# #             "metadata": metadata
# #         }
# #         self.devices[device_id] = device
# #         return device

# #     def get_device(self, device_id: str) -> Dict:
# #         return self.devices.get(device_id)

# #     def list_devices(self):
# #         return list(self.devices.keys())

# #     def revoke_device(self, device_id: str):
# #         if device_id in self.devices:
# #             del self.devices[device_id]
# #             return True
# #         return False
# """
# Device identity manager (simulation).
# Rewritten to avoid hardcoded secrets. Secrets should be provided via environment variables
# or generated securely and stored outside version control (e.g., vault, .env not committed).
# """
# import os
# import secrets
# import time
# from typing import Dict

# class DeviceRegistry:
#     def __init__(self):
#         # device_id -> metadata (including secret key for HMAC demo)
#         self.devices: Dict[str, Dict] = {}

#     def _generate_device_secret(self):
#         # 32 bytes hex secret
#         return secrets.token_hex(32)

#     def onboard_device(self, device_id: str, metadata: Dict = None) -> Dict:
#         """
#         Onboard a device. If metadata contains a 'secret' field it will be used,
#         otherwise a secure random secret is generated. In production, secrets must
#         be provisioned securely (not committed to code).
#         """
#         metadata = metadata or {}
#         secret = metadata.get("secret") or os.environ.get("DEV_SECRET") or self._generate_device_secret()
#         # store only hashed/derived data if needed; here we store secret for HMAC demo only.
#         self.devices[device_id] = {
#             "device_id": device_id,
#             "secret": secret,
#             "onboarded_at": int(time.time()),
#             "meta": {k:v for k,v in metadata.items() if k != "secret"}
#         }
#         return self.devices[device_id]

#     def get_device(self, device_id: str):
#         return self.devices.get(device_id)

#     def revoke_device(self, device_id: str):
#         if device_id in self.devices:
#             del self.devices[device_id]
#             return True
#         return False
"""Device identity manager (simulation).

Device secrets are never hardcoded. For demo purposes secrets are stored in-memory.
For production, integrate with a secure provisioning service or hardware root of trust.
"""
import os
import secrets
import time
from typing import Dict, Optional

class DeviceRegistry:
    def __init__(self):
        # device_id -> metadata (including secret key for HMAC demo)
        self.devices: Dict[str, Dict] = {}

    def _generate_device_secret(self) -> str:
        # 32 bytes hex secret (64 hex chars)
        return secrets.token_hex(32)

    def onboard_device(self, device_id: str, metadata: Optional[Dict] = None) -> Dict:
        """Onboard a device. Accepts optional metadata. If metadata contains 'secret' it will be used,
        otherwise an environment-provided secret prefix or a newly generated secret will be used.
        """
        metadata = metadata or {}
        # Allow injecting a specific secret via metadata for testing; otherwise use env or random.
        secret = metadata.get("secret") or os.environ.get("DEVICE_SECRET_PREFIX") or self._generate_device_secret()
        # persist minimal metadata and secret for demo only
        device = {
            "device_id": device_id,
            "secret": secret,
            "onboarded_at": int(time.time()),
            "metadata": {k:v for k,v in metadata.items() if k != "secret"}
        }
        self.devices[device_id] = device
        return device

    def get_device(self, device_id: str) -> Optional[Dict]:
        return self.devices.get(device_id)

    def list_devices(self):
        return list(self.devices.keys())

    def revoke_device(self, device_id: str) -> bool:
        if device_id in self.devices:
            del self.devices[device_id]
            return True
        return False
