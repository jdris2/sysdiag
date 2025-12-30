#! /usr/bin/env python3

# For Python3
# Author: Aaron Kaplan <aaron@lo-res.org>

import glob
import json
import math
import os
import xml.etree.ElementTree as ET

from sysdiagnose.utils.base import BaseAnalyserInterface, SysdiagnoseConfig
from sysdiagnose.utils.logger import logger
from sysdiagnose.parsers.wifi_known_networks import WifiKnownNetworksParser


class WifiGeolocationKmlAnalyser(BaseAnalyserInterface):
    description = "Generate KML file for wifi geolocations"
    format = "kml"

    def __init__(self, config: SysdiagnoseConfig, case_id: str):
        super().__init__(__file__, config, case_id)

    def get_result(self, force: bool = False):
        raise NotImplementedError("This function is not compatible with this module.")

    def save_result(self, force: bool = False, indent=None):
        self.execute()

    def execute(self):
        input_files = self._get_wifi_log_parsed_files()
        events = []
        if input_files:
            for file_path in input_files:
                events.extend(self._load_events(file_path))
        else:
            known_networks = WifiKnownNetworksParser(self.config, self.case_id).get_result(force=True)
            events.extend(self._events_from_known_networks(known_networks))

        if not events:
            logger.warning("No WiFi geolocation events found; skipping KML generation.")
            return

        return WifiGeolocationKmlAnalyser.generate_kml_from_wifi_events(events=events, output_file=self.output_file)

    # LATER merge this and wifi_geolocation.py to share as much common code as possible
    def generate_kml_from_wifi_events(events: list, output_file: str):
        # Create new KML root
        kml = ET.Element('kml', xmlns='http://www.opengis.net/kml/2.2')
        document = ET.SubElement(kml, 'Document')

        # Add tour elements
        tour = ET.SubElement(document, 'gx:Tour')
        ET.SubElement(tour, 'name').text = 'WiFi Tour'
        playlist = ET.SubElement(tour, 'gx:Playlist')

        for event in events:
            data = event.get('data', event)
            lat = WifiGeolocationKmlAnalyser._coerce_float(
                data.get('latitude', data.get('lat', data.get('LocationLatitude')))
            )
            lon = WifiGeolocationKmlAnalyser._coerce_float(
                data.get('longitude', data.get('lon', data.get('LocationLongitude')))
            )

            if lat is None or lon is None:
                continue
            if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
                continue

            ssid = data.get('ssid', data.get('SSID', ''))
            bssid = data.get('bssid', data.get('BSSID', ''))
            timestamp_str = event.get('datetime', data.get('timestamp', data.get('time', '')))
            signal_strength = data.get('rssi', data.get('signal_strength', data.get('signal', data.get('RSSI', ''))))

            description = (
                f"SSID: {ssid}\n"
                f"BSSID: {bssid}\n"
                f"Timestamp: {timestamp_str}\n"
                f"SignalStrength: {signal_strength}"
            )

            # Create new waypoint
            placemark = ET.SubElement(document, 'Placemark')
            ET.SubElement(placemark, 'name').text = ssid or bssid or 'Unknown WiFi'
            point = ET.SubElement(placemark, 'Point')
            ET.SubElement(point, 'coordinates').text = f"{lon},{lat},0"

            et_description = ET.SubElement(placemark, 'description')
            et_description.text = description

            # Add to tour playlist  # TODO ideally the toor should be generated in the same order as the timestamps
            flyto = ET.SubElement(playlist, 'gx:FlyTo')
            ET.SubElement(flyto, 'gx:duration').text = '5.0'  # Duration of each flyto
            ET.SubElement(flyto, 'gx:flyToMode').text = 'smooth'
            camera = ET.SubElement(flyto, 'Camera')
            ET.SubElement(camera, 'longitude').text = str(lon)
            ET.SubElement(camera, 'latitude').text = str(lat)
            ET.SubElement(camera, 'altitude').text = '500'  # Camera altitude
            ET.SubElement(camera, 'heading').text = '0'
            ET.SubElement(camera, 'tilt').text = '45'
            ET.SubElement(camera, 'roll').text = '0'

        # Convert the ElementTree to a string and save it to a file
        tree = ET.ElementTree(kml)
        tree.write(output_file)

        return

    def _get_wifi_log_parsed_files(self) -> list:
        patterns = [
            'wifi*log*.jsonl',
            'wifi*log*.json',
        ]
        files = []
        for pattern in patterns:
            files.extend(sorted(
                [
                    path for path in glob.glob(os.path.join(self.case_parsed_data_folder, pattern))
                    if os.path.isfile(path)
                ]
            ))
        return files

    def _load_events(self, file_path: str) -> list:
        _, ext = os.path.splitext(file_path)
        try:
            with open(file_path, 'r') as f:
                if ext == '.jsonl':
                    return [json.loads(line) for line in f if line.strip()]
                if ext == '.json':
                    data = json.load(f)
                    if isinstance(data, list):
                        return data
                    if isinstance(data, dict):
                        return data.get('events', [])
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logger.warning(f"Failed to parse WiFi log output file {file_path}: {exc}")
        return []

    def _events_from_known_networks(self, known_networks: dict) -> list:
        if not isinstance(known_networks, dict) or "error" in known_networks:
            return []

        events = []
        for network_name, network_data in known_networks.items():
            if not isinstance(network_data, dict):
                continue

            ssid = network_data.get("SSID", network_name)
            bssid = network_data.get("__OSSpecific__", {}).get("BSSID", "")
            timestamp = (
                network_data.get("AddedAt")
                or network_data.get("JoinedByUserAt")
                or network_data.get("UpdatedAt")
                or ""
            )

            bss_list = network_data.get("BSSList", [])
            if not isinstance(bss_list, list):
                continue

            for bss in bss_list:
                if not isinstance(bss, dict):
                    continue
                data = dict(bss)
                data.setdefault("SSID", ssid)
                if bssid:
                    data.setdefault("BSSID", bssid)
                if timestamp:
                    data.setdefault("timestamp", timestamp)
                events.append({"data": data, "datetime": timestamp})

        return events

    @staticmethod
    def _coerce_float(value):
        if value is None:
            return None
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if math.isnan(number) or math.isinf(number):
            return None
        return number
