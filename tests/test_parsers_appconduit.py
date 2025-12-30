import importlib
import os
import uuid
import unittest

from sysdiagnose.utils.base import BaseParserInterface
from tests import SysdiagnoseTestCase


def _find_appconduit_parser_name(config):
    for name, description in config.get_parsers().items():
        description = description or ""
        if "appconduit" in name.lower() or "appconduit" in description.lower():
            return name
    return None


def _load_parser_class(parser_name: str):
    module = importlib.import_module(f"sysdiagnose.parsers.{parser_name}")
    for attr in dir(module):
        obj = getattr(module, attr)
        if isinstance(obj, type) and issubclass(obj, BaseParserInterface) and obj is not BaseParserInterface:
            return obj
    return None


class TestParsersAppConduit(SysdiagnoseTestCase):

    def setUp(self):
        super().setUp()
        parser_name = _find_appconduit_parser_name(self.sd.config)
        if not parser_name:
            raise unittest.SkipTest("AppConduit parser not available")
        parser_class = _load_parser_class(parser_name)
        if not parser_class:
            raise unittest.SkipTest("AppConduit parser class not available")

        self.case_id = f"appconduit-{uuid.uuid4()}"
        self.parser = parser_class(self.sd.config, case_id=self.case_id)
        self.logs_dir = os.path.join(self.parser.case_data_folder, "logs", "AppConduit")
        os.makedirs(self.logs_dir, exist_ok=True)
        self.log_path = os.path.join(self.logs_dir, "AppConduit.log.0")
        self.fixture_path = os.path.join(
            os.path.dirname(__file__),
            "fixtures",
            "appconduit",
            "appconduit.log",
        )
        self._write_sysdiagnose_log()

    def _write_sysdiagnose_log(self):
        log_path = os.path.join(self.parser.case_data_folder, "sysdiagnose.log")
        with open(log_path, "w") as log_file:
            log_file.write(
                "IN_PROGRESS_sysdiagnose_2025.01.02_03-04-05+0000_iPhone-OS_iPhone_22A123\n"
            )

    def _copy_fixture(self):
        with open(self.fixture_path, "r") as source, open(self.log_path, "w") as dest:
            dest.write(source.read())

    def test_get_log_files_discovers_appconduit_log(self):
        self._copy_fixture()
        log_files = self.parser.get_log_files()
        self.assertIn(self.log_path, log_files)

    def test_parse_appconduit_log_with_malformed_lines(self):
        self._copy_fixture()
        result = self.parser.get_result(force=True)
        self.assertIsInstance(result, list)
        self.assertGreaterEqual(len(result), 2)

        for item in result:
            self.assert_has_required_fields_jsonl(item)
            self.assertEqual(item["module"], self.parser.module_name)
            self.assertIsInstance(item.get("data"), dict)

        data_keys = set(result[0].get("data", {}).keys())
        self.assertTrue(data_keys)
        self.assertTrue(any("bundle" in key for key in data_keys))
        self.assertTrue(any("host" in key for key in data_keys))
        self.assertTrue(any("port" in key for key in data_keys))

    def test_empty_appconduit_log_returns_empty(self):
        with open(self.log_path, "w") as log_file:
            log_file.write("")
        result = self.parser.get_result(force=True)
        self.assertTrue(result == [] or result == {} or "error" in result)

    def test_missing_appconduit_log_returns_empty(self):
        log_files = self.parser.get_log_files()
        self.assertEqual(log_files, [])
        result = self.parser.get_result(force=True)
        self.assertTrue(result == [] or result == {} or "error" in result)


if __name__ == "__main__":
    unittest.main()
