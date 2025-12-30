from sysdiagnose.analysers.wifi_geolocation_kml import WifiGeolocationKmlAnalyser
from tests import SysdiagnoseTestCase
import unittest
import os
import plistlib
import uuid


class TestAnalysersWifiGeolocationKml(SysdiagnoseTestCase):

    def test_analyse_wifi_geolocation_kml(self):
        for case_id, case in self.sd.cases().items():
            a = WifiGeolocationKmlAnalyser(self.sd.config, case_id=case_id)
            a.save_result(force=True)

            self.assertTrue(os.path.isfile(a.output_file))
            self.assertTrue(os.path.getsize(a.output_file) > 0)

            # FIXME check for something else within the file...

    def test_generate_kml_from_known_networks_fixture(self):
        case_id = f"wifi-kml-{uuid.uuid4()}"
        analyser = WifiGeolocationKmlAnalyser(self.sd.config, case_id=case_id)
        wifi_dir = os.path.join(analyser.case_data_folder, "WiFi")
        os.makedirs(wifi_dir, exist_ok=True)

        sysdiag_log = os.path.join(analyser.case_data_folder, "sysdiagnose.log")
        with open(sysdiag_log, "w") as log_file:
            log_file.write(
                "IN_PROGRESS_sysdiagnose_2025.01.02_03-04-05+0000_iPhone-OS_iPhone_22A123\n"
            )

        plist_path = os.path.join(wifi_dir, "com.apple.wifi.known-networks.plist")
        plist_data = {
            "TestNetwork": {
                "SSID": "TestNetwork",
                "AddedAt": "2025-01-01T12:00:00Z",
                "__OSSpecific__": {"BSSID": "aa:bb:cc:dd:ee:ff", "CHANNEL": "11"},
                "BSSList": [
                    {
                        "LocationLatitude": 37.33182,
                        "LocationLongitude": -122.03118,
                        "LocationAccuracy": 15
                    }
                ],
            }
        }
        with open(plist_path, "wb") as plist_file:
            plistlib.dump(plist_data, plist_file)

        analyser.save_result(force=True)
        self.assertTrue(os.path.isfile(analyser.output_file))
        with open(analyser.output_file, "r") as kml_file:
            kml_content = kml_file.read()
        self.assertIn("-122.03118,37.33182,0", kml_content)


if __name__ == '__main__':
    unittest.main()
