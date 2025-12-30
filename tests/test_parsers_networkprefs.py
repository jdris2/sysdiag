import os
import plistlib
import uuid
import unittest

from sysdiagnose.parsers.networkprefs import NetworkPreferencesParser
from tests import SysdiagnoseTestCase


class TestParsersNetworkPreferences(SysdiagnoseTestCase):

    def setUp(self):
        super().setUp()
        self.case_id = f"networkprefs-{uuid.uuid4()}"
        self.parser = NetworkPreferencesParser(self.sd.config, case_id=self.case_id)
        self.networking_dir = os.path.join(self.parser.case_data_folder, "logs", "Networking")
        os.makedirs(self.networking_dir, exist_ok=True)
        self.plist_path = os.path.join(self.networking_dir, "preferences.plist")

    def _write_plist(self, data: dict):
        with open(self.plist_path, "wb") as plist_file:
            plistlib.dump(data, plist_file)

    def test_missing_preferences_file_returns_empty(self):
        result = self.parser.get_result(force=True)
        self.assertEqual(result, {})

    def test_get_log_files_discovers_preferences_plist(self):
        self._write_plist({"System": {"System": {"ComputerName": "Test"}}})
        log_files = self.parser.get_log_files()
        self.assertIn(self.plist_path, log_files)

    def test_malformed_preferences_plist_reports_error(self):
        with open(self.plist_path, "wb") as malformed_file:
            malformed_file.write(b"not a plist")
        result = self.parser.get_result(force=True)
        self.assertIn("error", result)
        self.assertIsInstance(result["error"], str)

    def test_schema_variations_are_normalized(self):
        data = {
            "System": {
                "System": {
                    "ComputerName": "TestComputer",
                    "HostName": "TestHost"
                },
                "Network": {
                    "HostNames": {
                        "LocalHostName": "TestLocal"
                    }
                }
            }
        }
        self._write_plist(data)
        result = self.parser.get_result(force=True)
        self.assertEqual(result["system"]["computer_name"], "TestComputer")
        self.assertEqual(result["system"]["host_name"], "TestHost")
        self.assertEqual(result["network"]["host_names"]["LocalHostName"], "TestLocal")
        self.assertIn("raw", result)

    def test_missing_sections_do_not_raise(self):
        data = {"System": {}}
        self._write_plist(data)
        result = self.parser.get_result(force=True)
        self.assertEqual(result["system"]["computer_name"], None)
        self.assertEqual(result["network"]["host_names"], {})

    def test_empty_preferences_plist_returns_defaults(self):
        self._write_plist({})
        result = self.parser.get_result(force=True)
        self.assertEqual(result["system"]["computer_name"], None)
        self.assertEqual(result["system"]["host_name"], None)
        self.assertEqual(result["network"]["host_names"], {})
        self.assertIn("raw", result)


if __name__ == "__main__":
    unittest.main()
