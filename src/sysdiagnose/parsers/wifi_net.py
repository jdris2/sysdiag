#! /usr/bin/env python3

# For Python3
# Parser for WiFi wifi*.log files (networks and geolocation)

import glob
import os
import re
import shlex
from datetime import datetime

from sysdiagnose.utils.base import BaseParserInterface, SysdiagnoseConfig, Event
from sysdiagnose.utils.logger import logger


class WifiNetParser(BaseParserInterface):
    description = "Parsing WiFi wifi*.log network and geolocation entries"
    format = "jsonl"

    def __init__(self, config: SysdiagnoseConfig, case_id: str):
        super().__init__(__file__, config, case_id)

    def get_log_files(self) -> list:
        log_files = []
        patterns = [
            'WiFi/wifi*.log*',
            'WiFi/*/wifi*.log*',
            'WiFi/**/wifi*.log*'
        ]
        for pattern in patterns:
            log_files.extend(glob.glob(os.path.join(self.case_data_subfolder, pattern), recursive=True))
        log_files = [lf for lf in log_files if not lf.endswith('.tgz')]
        return sorted(set(log_files))

    def execute(self) -> list | dict:
        output = []
        for logfile in self.get_log_files():
            output.extend(self.parse_file(logfile))
        if not output and not self.get_log_files():
            logger.warning("No WiFi wifi*.log files found.")
        return output

    def parse_file(self, path: str) -> list:
        events = []
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line_no, line in enumerate(f, start=1):
                line = line.rstrip('\n')
                try:
                    events.extend(self.parse_line(line, path, line_no))
                except Exception as exc:
                    logger.warning(f"Failed parsing WiFi log line {line_no} in {path}: {exc}")
        return events

    def parse_line(self, line: str, logfile: str, line_no: int) -> list:
        events = []
        timestamp, remainder, timestamp_desc = self.parse_timestamp_prefix(line)
        if not remainder:
            remainder = line
        remainder = remainder.replace('<NOTICE>:', '').replace('<ERROR>:', '').strip()

        # Known network scan patterns
        if 'AJScan: Filtered networks -' in remainder:
            networks = self.extract_network_list(remainder, separator='-')
            for net in networks:
                events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                    "event_type": "filtered_networks",
                    "ssid": net
                }))
            return events

        if 'Scanning 2Ghz Channels found:' in remainder or 'Scanning 5Ghz Channels found:' in remainder:
            channels = self.extract_csv_list(remainder)
            for channel in channels:
                events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                    "event_type": "channels_found",
                    "channel": channel
                }))
            return events

        if 'Preparing background scan request for ' in remainder:
            networks = self.extract_background_scan_networks(remainder)
            for net in networks:
                events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                    "event_type": "background_scan_request",
                    "ssid": net
                }))
            return events

        if 'Scanning for MRU Networks:' in remainder:
            entries = self.extract_mru_networks(remainder)
            for entry in entries:
                events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                    "event_type": "mru_networks",
                    "ssid": entry.get("ssid"),
                    "channel": entry.get("channel")
                }))
            return events

        if '__WiFiDeviceManagerReleasePpmResource: PPM attached - still connected to ' in remainder:
            ssid = remainder.split('still connected to ', 1)[-1].strip().rstrip('.')
            events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                "event_type": "ppm_attached",
                "ssid": ssid
            }))
            return events

        if '__WiFiDeviceManagerAutoAssociate: Already connected to ' in remainder:
            ssid = remainder.split('Already connected to ', 1)[-1].strip().rstrip('.')
            events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                "event_type": "already_connected",
                "ssid": ssid
            }))
            return events

        # Geolocation patterns (from wifi-kml legacy logic)
        geo_event_type = self.match_geolocation_event_type(remainder)
        if geo_event_type:
            geo_data = self.extract_location_fields(remainder)
            events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, {
                "event_type": geo_event_type,
                **geo_data
            }))
            return events

        # Generic field extraction for schema drift
        field_data = self.extract_generic_fields(remainder)
        if field_data:
            events.append(self.build_event(timestamp, timestamp_desc, logfile, line_no, remainder, field_data))
        return events

    def build_event(self, timestamp, timestamp_desc, logfile, line_no, raw, data: dict) -> dict:
        data = {k: v for k, v in data.items() if v not in (None, '')}
        data.update({
            "logfile": logfile,
            "line": line_no,
            "raw": raw
        })
        message = self.build_message(data)
        event = Event(
            datetime=timestamp,
            message=message,
            module=self.module_name,
            timestamp_desc=timestamp_desc,
            data=data
        )
        return event.to_dict()

    def build_message(self, data: dict) -> str:
        if data.get("ssid"):
            return f"WiFi {data.get('event_type', 'event')}: {data['ssid']}"
        if data.get("latitude") and data.get("longitude"):
            return f"WiFi {data.get('event_type', 'location')}: {data['latitude']}, {data['longitude']}"
        return "WiFi log entry"

    def parse_timestamp_prefix(self, line: str):
        patterns = [
            ("%m/%d/%Y %H:%M:%S.%f", r"^(?P<ts>\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2}\.\d{3,6})\s+(?P<rest>.*)$"),
            ("%m/%d/%Y %H:%M:%S", r"^(?P<ts>\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2})\s+(?P<rest>.*)$"),
            ("%Y-%m-%d %H:%M:%S.%f", r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3,6})\s+(?P<rest>.*)$"),
            ("%Y-%m-%d %H:%M:%S", r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$"),
            ("%a %b %d %H:%M:%S %Y", r"^(?P<ts>\w{3} \w{3} \d{1,2} \d{2}:\d{2}:\d{2} \d{4})\s+(?P<rest>.*)$"),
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
                    timestamp = timestamp.replace(tzinfo=self.sysdiagnose_creation_datetime.tzinfo)
                return timestamp, rest, "wifi log timestamp"
            except Exception:
                return self.sysdiagnose_creation_datetime, line, "wifi log timestamp missing; used sysdiagnose creation time"
        return self.sysdiagnose_creation_datetime, line, "wifi log timestamp missing; used sysdiagnose creation time"

    @staticmethod
    def extract_network_list(text: str, separator: str) -> list:
        try:
            _, tail = text.split(separator, 1)
        except ValueError:
            tail = text
        items = tail.replace('...', '').strip().split()
        return [item.strip().strip(',') for item in items if item.strip()]

    @staticmethod
    def extract_csv_list(text: str) -> list:
        if ':' in text:
            text = text.split(':', 1)[1]
        return [item.strip() for item in text.split(',') if item.strip()]

    @staticmethod
    def extract_background_scan_networks(text: str) -> list:
        match = re.search(r'Preparing background scan request for (.*) on channels:', text)
        if not match:
            match = re.search(r'Preparing background scan request for (.*) Background Scan Caching is Enabled', text)
        if not match:
            return []
        return shlex.split(match.group(1))

    @staticmethod
    def extract_mru_networks(text: str) -> list:
        segments = text.split('  ')
        if 'Scanning for MRU Networks:' in segments[0]:
            segments = segments[1:]
        networks = []
        for segment in segments:
            segment = segment.strip()
            if not segment:
                continue
            match = re.search(r'"(?P<ssid>[^"]+)" on channels:\s*(?P<channel>.+)', segment)
            if match:
                networks.append({"ssid": match.group("ssid"), "channel": match.group("channel").strip()})
            else:
                networks.append({"ssid": segment.strip('"')})
        return networks

    @staticmethod
    def match_geolocation_event_type(text: str) -> str | None:
        mapping = {
            "didUpdateLocations": "didUpdateLocations",
            "__WiFiManagerGeoTagNetwork": "__WiFiManagerGeoTagNetwork",
            "__WiFiManagerLocationManagerCallback": "__WiFiManagerLocationManagerCallback",
            "__WiFiLocaleManagerLocationManagerCallback": "__WiFiLocaleManagerLocationManagerCallback",
            "WiFiLocaleManagerCheckLocale": "WiFiLocaleManagerCheckLocale",
            "__WiFiDeviceManagerAttemptNetworkTransition": "__WiFiDeviceManagerAttemptNetworkTransition",
            "__WiFiDeviceManagerScanPreviousNetworkChannel": "__WiFiDeviceManagerScanPreviousNetworkChannel",
            "WiFiManagerCopyCurrentLocation": "WiFiManagerCopyCurrentLocation",
        }
        for key, value in mapping.items():
            if key in text:
                return value
        return None

    @staticmethod
    def extract_location_fields(text: str) -> dict:
        data = {}
        # Key=value style
        lat_match = re.search(r"latitude[=:]\s*([+-]?\d+(?:\.\d+)?)", text, re.IGNORECASE)
        lon_match = re.search(r"longitude[=:]\s*([+-]?\d+(?:\.\d+)?)", text, re.IGNORECASE)
        if lat_match:
            data["latitude"] = lat_match.group(1)
        if lon_match:
            data["longitude"] = lon_match.group(1)

        # currentLocation:<+44.38199906,+9.06126224>
        if "currentLocation" in text and ("latitude" not in data or "longitude" not in data):
            loc_match = re.search(r"currentLocation:\<(?P<coords>[+\-0-9.,]+)\>", text)
            if loc_match:
                coords = loc_match.group("coords").split(',')
                if len(coords) >= 2:
                    data["latitude"] = coords[0].strip()
                    data["longitude"] = coords[1].strip()

        acc_match = re.search(r"(?:Accuracy|LocationAccuracy)[=:]\s*([+\-]?\d+(?:\.\d+)?)", text, re.IGNORECASE)
        if acc_match:
            data["accuracy"] = acc_match.group(1)

        source_match = re.search(r"source[=:]\s*([A-Za-z0-9._-]+)", text, re.IGNORECASE)
        if source_match:
            data["location_source"] = source_match.group(1)

        return data

    @staticmethod
    def extract_generic_fields(text: str) -> dict:
        data = {}
        key_map = {
            "ssid": "ssid",
            "bssid": "bssid",
            "rssi": "rssi",
            "channel": "channel",
            "security": "security",
            "auth": "security",
            "akm": "security",
        }
        for key, normalized in key_map.items():
            match = re.search(rf"{key}\s*[=:]\s*([^,;\]]+)", text, re.IGNORECASE)
            if match:
                value = match.group(1).strip().strip('"')
                data[normalized] = value

        if "latitude" in text or "longitude" in text or "currentLocation" in text:
            data.update(WifiNetParser.extract_location_fields(text))

        if data:
            data["event_type"] = data.get("event_type", "wifi_log")
        return data
