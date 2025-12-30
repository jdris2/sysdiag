#! /usr/bin/env python3

import glob
import os

import sysdiagnose.utils.misc as misc
from sysdiagnose.utils.base import BaseParserInterface, SysdiagnoseConfig
from sysdiagnose.utils.logger import logger


def _format_error_message(error_value):
    if error_value is None:
        return "Unknown error"
    if isinstance(error_value, list):
        return "; ".join(str(item) for item in error_value)
    return str(error_value)


class NetworkPreferencesParser(BaseParserInterface):
    description = "Parsing networking preferences plist file"

    def __init__(self, config: SysdiagnoseConfig, case_id: str):
        super().__init__(__file__, config, case_id)

    def get_log_files(self) -> list:
        log_files_globs = [
            "logs/Networking/preferences.plist"
        ]
        log_files = []
        for log_files_glob in log_files_globs:
            log_files.extend(glob.glob(os.path.join(self.case_data_subfolder, log_files_glob)))
        return log_files

    def execute(self) -> dict:
        log_files = self.get_log_files()
        if not log_files:
            logger.warning("No networking preferences plist found for case %s", self.case_id)
            return {}

        plist_data = misc.load_plist_file_as_json(log_files[0])
        if plist_data is None:
            logger.warning("Failed to load preferences plist for case %s", self.case_id)
            return {}

        if "error" in plist_data:
            error_message = _format_error_message(plist_data.get("error"))
            logger.warning("Unable to parse preferences plist for case %s: %s", self.case_id, error_message)
            return {"error": error_message}

        return self._build_result(plist_data)

    def _build_result(self, plist_data: dict) -> dict:
        system_wrapper = plist_data.get("System")
        if not isinstance(system_wrapper, dict):
            system_wrapper = {}

        system_section = system_wrapper.get("System")
        if not isinstance(system_section, dict):
            system_section = {}

        network_section = system_wrapper.get("Network")
        if not isinstance(network_section, dict):
            network_section = {}

        host_names = network_section.get("HostNames")
        if not isinstance(host_names, dict):
            host_names = {}

        system_info = {
            "computer_name": system_section.get("ComputerName"),
            "host_name": system_section.get("HostName")
        }
        network_info = {
            "host_names": host_names if isinstance(host_names, dict) else {}
        }

        return {
            "system": system_info,
            "network": network_info,
            "raw": plist_data
        }
