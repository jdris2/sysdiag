import os
import plistlib
import uuid
import unittest

from sysdiagnose.parsers.networkinterfaces import NetworkInterfacesParser
from tests import SysdiagnoseTestCase


class TestParsersNetworkInterfaces(SysdiagnoseTestCase):

    def setUp(self):
        super().setUp()
        self.case_id = f"networkinterfaces-{uuid.uuid4()}"
        self.parser = NetworkInterfacesParser(self.sd.config, case_id=self.case_id)
        self.networking_dir = os.path.join(self.parser.case_data_folder, "logs", "Networking")
        os.makedirs(self.networking_dir, exist_ok=True)
        self.plist_path = os.path.join(self.networking_dir, "NetworkInterfaces.plist")

    def _write_plist(self, data: dict):
        with open(self.plist_path, "wb") as plist_file:
            plistlib.dump(data, plist_file)

    def test_missing_networkinterfaces_file_returns_empty(self):
        result = self.parser.get_result(force=True)
        self.assertEqual(result, [])

    def test_get_log_files_discovers_networkinterfaces_plist(self):
        self._write_plist({"Interfaces": []})
        log_files = self.parser.get_log_files()
        self.assertIn(self.plist_path, log_files)

    def test_malformed_networkinterfaces_plist_reports_error(self):
        with open(self.plist_path, "wb") as malformed_file:
            malformed_file.write(b"not a plist")
        result = self.parser.get_result(force=True)
        self.assertEqual(len(result), 1)
        self.assertIn("error", result[0])
        self.assertIsInstance(result[0]["error"], str)

    def test_schema_variations_are_normalized(self):
        data = {
            "Interfaces": [
                {
                    "BSD Name": "en0",
                    "Active": True,
                    "IOMACAddress": b"\x01\x02\x03\x04\x05\x06",
                    "IOPathMatch": "/devices/virtual/en0",
                    "SCNetworkInterfaceInfo": {
                        "UserDefinedName": "Primary"
                    }
                },
                {
                    "BSD Name": "en1",
                    "Active": False
                }
            ]
        }
        self._write_plist(data)
        result = self.parser.get_result(force=True)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["bsd_name"], "en0")
        self.assertEqual(result[0]["io_mac_address"], "010203040506")
        self.assertEqual(result[0]["user_defined_name"], "Primary")
        self.assertTrue(result[0]["sc_network_interface_info"])
        self.assertIn("raw", result[0])
        self.assertEqual(result[1]["user_defined_name"], None)
        self.assertEqual(result[1]["sc_network_interface_info"], {})

    def test_missing_interfaces_list_returns_empty(self):
        self._write_plist({"Interfaces": {}})
        result = self.parser.get_result(force=True)
        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
