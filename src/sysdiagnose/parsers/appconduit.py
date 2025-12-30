#! /usr/bin/env python3

# For Python3
# Parser for AppConduit logs

import glob
import os
import re
from datetime import datetime

from sysdiagnose.utils.base import BaseParserInterface, SysdiagnoseConfig, Event
from sysdiagnose.utils.logger import logger


class AppConduitParser(BaseParserInterface):
    description = "Parsing AppConduit connection logs"
    format = "jsonl"

    def __init__(self, config: SysdiagnoseConfig, case_id: str):
        super().__init__(__file__, config, case_id)

    def get_log_files(self) -> list:
        log_files_globs = [
            'logs/AppConduit/AppConduit.log*'
        ]
        log_files = []
        for log_files_glob in log_files_globs:
            log_files.extend(glob.glob(os.path.join(self.case_data_subfolder, log_files_glob)))
        return log_files

    def execute(self) -> list | dict:
        output = []
        for logfile in self.get_log_files():
            output.extend(self.parse_file(logfile))
        return output

    def parse_file(self, path: str) -> list:
        events = []
        pending_lines = []
        pending_line_no = None
        pending_timestamp = None
        pending_timestamp_desc = None
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line_no, line in enumerate(f, start=1):
                line = line.rstrip('\n')
                timestamp, remainder = AppConduitParser.parse_timestamp_prefix(line, self.sysdiagnose_creation_datetime.tzinfo)
                if timestamp:
                    if pending_lines:
                        events.extend(self.build_events_from_entry(
                            raw_entry='\n'.join(pending_lines),
                            timestamp=pending_timestamp,
                            timestamp_desc=pending_timestamp_desc,
                            logfile=path,
                            line_no=pending_line_no
                        ))
                    pending_lines = [remainder]
                    pending_line_no = line_no
                    pending_timestamp = timestamp
                    pending_timestamp_desc = "appconduit log timestamp"
                else:
                    if not pending_lines:
                        pending_lines = [line]
                        pending_line_no = line_no
                        pending_timestamp = self.sysdiagnose_creation_datetime
                        pending_timestamp_desc = "appconduit log entry timestamp missing; used sysdiagnose creation time"
                    else:
                        pending_lines.append(line)

        if pending_lines:
            events.extend(self.build_events_from_entry(
                raw_entry='\n'.join(pending_lines),
                timestamp=pending_timestamp,
                timestamp_desc=pending_timestamp_desc,
                logfile=path,
                line_no=pending_line_no
            ))
        return events

    @staticmethod
    def parse_timestamp_prefix(line: str, tzinfo):
        patterns = [
            ("%a %b %d %H:%M:%S %Y", r"^(?P<ts>\w{3} \w{3} \d{1,2} \d{2}:\d{2}:\d{2} \d{4})\s+(?P<rest>.*)$"),
            ("%Y-%m-%d %H:%M:%S.%f", r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3,6})\s+(?P<rest>.*)$"),
            ("%Y-%m-%d %H:%M:%S", r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$"),
            ("%m/%d/%Y %H:%M:%S.%f", r"^(?P<ts>\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2}\.\d{3,6})\s+(?P<rest>.*)$"),
            ("%m/%d/%Y %H:%M:%S", r"^(?P<ts>\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2})\s+(?P<rest>.*)$"),
        ]
        for fmt, regex in patterns:
            match = re.match(regex, line)
            if not match:
                continue
            ts = match.group('ts')
            rest = match.group('rest')
            try:
                timestamp = datetime.strptime(ts, fmt)
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=tzinfo)
                return timestamp, rest
            except Exception:
                return None, line
        return None, line

    def build_events_from_entry(self, raw_entry: str, timestamp, timestamp_desc: str, logfile: str, line_no: int) -> list:
        entry = raw_entry.strip()
        if not entry:
            return []
        data = AppConduitParser.parse_appconduit_entry(entry)
        data.update({
            "logfile": logfile,
            "line": line_no,
            "raw": entry
        })
        message = AppConduitParser.build_message(data)
        event = Event(
            datetime=timestamp,
            message=message,
            module=self.module_name,
            timestamp_desc=timestamp_desc,
            data=data
        )
        return [event.to_dict()]

    @staticmethod
    def build_message(data: dict) -> str:
        parts = []
        if data.get("event_type"):
            parts.append(data["event_type"])
        if data.get("app_bundle_id"):
            parts.append(data["app_bundle_id"])
        if data.get("remote_host") or data.get("remote_port"):
            host = data.get("remote_host", "")
            port = data.get("remote_port", "")
            parts.append(f"{host}:{port}".strip(':'))
        if data.get("direction"):
            parts.append(data["direction"])
        if parts:
            return " ".join(parts)
        return "AppConduit log entry"

    @staticmethod
    def parse_appconduit_entry(entry: str) -> dict:
        data = {}

        known_patterns = [
            ("device_connected", r"\[ACXCompanionSyncConnectionManager devicesAreNowConnected:\]: Device (?P<device>\S+)"),
            ("device_disconnected", r"\[ACXCompanionSyncConnectionManager devicesAreNoLongerConnected:\]: Device (?P<device>\S+)"),
            ("reunion_sync_start", r"\[ACXCompanionSyncConnection performReunionSyncWithReason:\]_block_invoke: Starting reunion sync because (?P<reason>.*)"),
            ("reachability_resuming", r"\[ACXInstallQueue reachabilityChangedForDevice:\]_block_invoke: Resuming because (?P<reason>.*)"),
            ("reachability_suspending", r"\[ACXInstallQueue reachabilityChangedForDevice:\]_block_invoke: Suspending because (?P<reason>.*)"),
        ]
        for event_type, regex in known_patterns:
            match = re.search(regex, entry)
            if match:
                data["event_type"] = event_type
                data.update({k: v.strip() for k, v in match.groupdict().items() if v})
                if "device" not in data and event_type in ("reachability_resuming", "reachability_suspending", "reunion_sync_start"):
                    data["device"] = entry.strip().split()[-1]
                break

        bundle_match = re.search(r"(?i)(?:bundle(?:identifier|id)?|bundle_id)\s*[:=]\s*([A-Za-z0-9._-]+)", entry)
        if bundle_match:
            data["app_bundle_id"] = bundle_match.group(1)

        proto_match = re.search(r"\b(TCP|UDP|QUIC|TLS|HTTP|HTTPS)\b", entry, re.IGNORECASE)
        if proto_match:
            data["protocol"] = proto_match.group(1).upper()

        direction = AppConduitParser.infer_direction(entry)
        if direction:
            data["direction"] = direction

        local_addr = AppConduitParser.extract_host_port(entry, prefix=r"(?i)local(?:host|addr)?")
        if local_addr:
            data["local_host"] = local_addr.get("host")
            data["local_port"] = local_addr.get("port")

        remote_addr = AppConduitParser.extract_host_port(entry, prefix=r"(?i)remote(?:host|addr)?")
        if remote_addr:
            data["remote_host"] = remote_addr.get("host")
            data["remote_port"] = remote_addr.get("port")

        if "remote_host" not in data or "remote_port" not in data:
            host_match = re.search(r"(?i)\bhost\s*[:=]\s*(?P<host>[^,\s]+)", entry)
            port_match = re.search(r"(?i)\bport\s*[:=]\s*(?P<port>\d{1,5})", entry)
            if host_match:
                data.setdefault("remote_host", host_match.group("host").strip("[]"))
            if port_match:
                data.setdefault("remote_port", port_match.group("port"))

        if "remote_host" not in data or "remote_port" not in data:
            host_port = AppConduitParser.extract_first_host_port(entry)
            if host_port:
                data.setdefault("remote_host", host_port.get("host"))
                data.setdefault("remote_port", host_port.get("port"))

        return data

    @staticmethod
    def infer_direction(entry: str) -> str | None:
        lowered = entry.lower()
        if any(token in lowered for token in ["incoming", "accept", "accepted", "from "]):
            return "inbound"
        if any(token in lowered for token in ["outgoing", "connecting", "connect to", "to "]):
            return "outbound"
        return None

    @staticmethod
    def extract_first_host_port(entry: str) -> dict | None:
        match = re.search(r"(?P<host>(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.\-]+|\[[0-9a-fA-F:]+\])):(?P<port>\d{1,5})", entry)
        if match:
            return {"host": match.group("host").strip("[]"), "port": match.group("port")}
        return None

    @staticmethod
    def extract_host_port(entry: str, prefix: str) -> dict | None:
        match = re.search(rf"{prefix}\s*[:=]\s*(?P<host>[^,\s]+)(?::(?P<port>\d{{1,5}}))?", entry)
        if match:
            return {"host": match.group("host").strip("[]"), "port": match.group("port")}
        return None
