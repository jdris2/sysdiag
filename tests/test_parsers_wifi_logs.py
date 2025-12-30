import importlib
import os
import uuid
import unittest

from sysdiagnose.utils.base import BaseParserInterface
from tests import SysdiagnoseTestCase


def _find_wifi_log_parser_name(config):
    excluded = {"wifiscan", "wifisecurity", "wifi_known_networks", "wifinetworks"}
    for name, description in config.get_parsers().items():
        name_lower = name.lower()
        description = (description or "").lower()
        if name_lower in excluded:
            continue
        if "wifi" in name_lower and ("log" in name_lower or "net" in name_lower):
            return name
        if "wifi log" in description or "wifi logs" in description:
            return name
    return None


def _load_parser_class(parser_name: str):
    module = importlib.import_module(f"sysdiagnose.parsers.{parser_name}")
    for attr in dir(module):
        obj = getattr(module, attr)
        if isinstance(obj, type) and issubclass(obj, BaseParserInterface) and obj is not BaseParserInterface:
            return obj
    return None


def _has_geo_keys(data: dict) -> bool:
    data_keys = [key.lower() for key in data.keys()]
    return any("lat" in key for key in data_keys) and any("lon" in key for key in data_keys)


class TestParsersWifiLogs(SysdiagnoseTestCase):

    def setUp(self):
        super().setUp()
        parser_name = _find_wifi_log_parser_name(self.sd.config)
        if not parser_name:
            raise unittest.SkipTest("Wifi log parser not available")
        parser_class = _load_parser_class(parser_name)
        if not parser_class:
            raise unittest.SkipTest("Wifi log parser class not available")

        self.case_id = f"wifi-logs-{uuid.uuid4()}"
        self.parser = parser_class(self.sd.config, case_id=self.case_id)
        self.logs_dir = os.path.join(self.parser.case_data_folder, "WiFi")
        os.makedirs(self.logs_dir, exist_ok=True)
        self.log_path = os.path.join(self.logs_dir, "wifi-test.log")
        self.fixture_dir = os.path.join(os.path.dirname(__file__), "fixtures", "wifi_logs")
        self._write_sysdiagnose_log()

    def _write_sysdiagnose_log(self):
        log_path = os.path.join(self.parser.case_data_folder, "sysdiagnose.log")
        with open(log_path, "w") as log_file:
            log_file.write(
                "IN_PROGRESS_sysdiagnose_2025.01.02_03-04-05+0000_iPhone-OS_iPhone_22A123\n"
            )

    def _copy_fixture(self, fixture_name: str):
        fixture_path = os.path.join(self.fixture_dir, fixture_name)
        with open(fixture_path, "r") as source, open(self.log_path, "w") as dest:
            dest.write(source.read())

    def test_get_log_files_discovers_wifi_log(self):
        self._copy_fixture("wifi_log_no_geo.log")
        log_files = self.parser.get_log_files()
        self.assertIn(self.log_path, log_files)

    def test_parse_wifi_log_with_geolocation(self):
        self._copy_fixture("wifi_log_with_geo.log")
        result = self.parser.get_result(force=True)
        self.assertIsInstance(result, list)
        self.assertGreaterEqual(len(result), 2)

        for item in result:
            self.assert_has_required_fields_jsonl(item)
            self.assertEqual(item["module"], self.parser.module_name)
            self.assertIsInstance(item.get("data"), dict)
            data_keys = [key.lower() for key in item.get("data", {}).keys()]
            self.assertTrue(any("ssid" in key for key in data_keys))
            self.assertTrue(any("bssid" in key for key in data_keys))

        self.assertTrue(_has_geo_keys(result[0].get("data", {})))

    def test_parse_wifi_log_without_geolocation(self):
        self._copy_fixture("wifi_log_no_geo.log")
        result = self.parser.get_result(force=True)
        self.assertIsInstance(result, list)
        self.assertGreaterEqual(len(result), 2)
        self.assertFalse(_has_geo_keys(result[0].get("data", {})))

    def test_empty_wifi_log_returns_empty(self):
        with open(self.log_path, "w") as log_file:
            log_file.write("")
        result = self.parser.get_result(force=True)
        self.assertTrue(result == [] or result == {} or "error" in result)

    def test_missing_wifi_log_returns_empty(self):
        log_files = self.parser.get_log_files()
        self.assertEqual(log_files, [])
        result = self.parser.get_result(force=True)
        self.assertTrue(result == [] or result == {} or "error" in result)


if __name__ == "__main__":
    unittest.main()
