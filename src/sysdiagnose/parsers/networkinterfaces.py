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


def _normalize_mac_address(value):
    if isinstance(value, bytes):
        try:
            return value.hex()
        except Exception:
            return value.decode(errors="ignore")
    if isinstance(value, str):
        if any(ord(ch) < 32 for ch in value):
            try:
                return value.encode("latin-1").hex()
            except Exception:
                return value
    return value


class NetworkInterfacesParser(BaseParserInterface):
    description = "Parsing NetworkInterfaces plist file"

    def __init__(self, config: SysdiagnoseConfig, case_id: str):
        super().__init__(__file__, config, case_id)

    def get_log_files(self) -> list:
        log_files_globs = [
            "logs/Networking/NetworkInterfaces.plist"
        ]
        log_files = []
        for log_files_glob in log_files_globs:
            log_files.extend(glob.glob(os.path.join(self.case_data_subfolder, log_files_glob)))
        return log_files

    def execute(self) -> list:
        log_files = self.get_log_files()
        if not log_files:
            logger.warning("Missing NetworkInterfaces plist for case %s", self.case_id)
            return []

        plist_data = misc.load_plist_file_as_json(log_files[0])
        if not plist_data:
            logger.warning("NetworkInterfaces plist empty for case %s", self.case_id)
            return []

        if "error" in plist_data:
            error_message = _format_error_message(plist_data.get("error"))
            logger.warning("Unable to parse NetworkInterfaces plist for case %s: %s", self.case_id, error_message)
            return [{"error": error_message}]

        interfaces = plist_data.get("Interfaces")
        if not isinstance(interfaces, list):
            logger.warning("No Interfaces list present in NetworkInterfaces plist for case %s", self.case_id)
            return []

        return [self._build_entry(interface) for interface in interfaces if isinstance(interface, dict)]

    def _build_entry(self, interface: dict) -> dict:
        sc_info = interface.get("SCNetworkInterfaceInfo", {})
        if not isinstance(sc_info, dict):
            sc_info = {}

        return {
            "bsd_name": interface.get("BSD Name"),
            "active": interface.get("Active"),
            "io_mac_address": _normalize_mac_address(interface.get("IOMACAddress")),
            "io_path_match": interface.get("IOPathMatch"),
            "user_defined_name": sc_info.get("UserDefinedName"),
            "sc_network_interface_info": sc_info,
            "raw": interface
        }
