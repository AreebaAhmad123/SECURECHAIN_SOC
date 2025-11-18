import sys, os
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)
import unittest
from src.core.device_identity import DeviceRegistry

class TestDeviceRegistry(unittest.TestCase):
    def test_onboard_get_revoke(self):
        reg = DeviceRegistry()
        d = reg.onboard_device("d1")
        self.assertIn("secret", d)
        self.assertEqual(reg.get_device("d1")["device_id"], "d1")
        self.assertTrue(reg.revoke_device("d1"))
        self.assertIsNone(reg.get_device("d1"))

if __name__ == "__main__":
    unittest.main()
