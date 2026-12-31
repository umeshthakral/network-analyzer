import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.engagement import Assessment, EngagementStore
from core.wireless_checks import assess_wireless
from scanner import WiFiSecurityScanner, wifi_scan_readiness


SCAN = """SSID 1 : Office
    Authentication : WPA2-Personal
    Encryption : CCMP
    BSSID 1 : aa:bb:cc:dd:ee:ff
         Signal : 80%
"""


class EngagementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = EngagementStore(Path(self.temp.name))
        self.network = WiFiSecurityScanner().parse_networks(SCAN)[0]
        self.expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        self.store.create("Acme", "Reviewer", "Office", "aa:bb:cc:dd:ee:ff", self.expiry)

    def test_parser_retains_bssid_and_assessment_is_in_scope(self):
        self.assertEqual(self.network["bssids"][0]["bssid"], "aa:bb:cc:dd:ee:ff")
        self.store.observe(self.network)
        self.assertEqual(len(self.store.assets), 1)
        self.assertIn("AP AA:BB:CC:DD:EE:FF", self.store.report())
        result = assess_wireless(self.network, self.store.engagement)
        self.assertEqual(result[0].outcome, "not_detected")
        self.assertEqual(result[0].bssid, "AA:BB:CC:DD:EE:FF")

    def test_netsh_header_is_not_a_selectable_network(self):
        output = ("Interface name : Wi-Fi\nThere are 2 networks currently visible.\n\n"
                  + SCAN
                  + "SSID 2 : Guest\n    Authentication : Open\n    Encryption : None\n"
                  + "    BSSID 1 : 00:11:22:33:44:55\n")
        networks = WiFiSecurityScanner().parse_networks(output)
        self.assertEqual([item["ssid"] for item in networks], ["Office", "Guest"])
        self.assertEqual(networks[0]["bssids"][0]["bssid"], "aa:bb:cc:dd:ee:ff")

    @patch("scanner.subprocess.run")
    def test_missing_wifi_interface_is_reported_before_scanning(self, run):
        run.return_value = SimpleNamespace(returncode=1, stdout="")
        ready, message = wifi_scan_readiness()
        self.assertFalse(ready)
        self.assertIn("virtual Ethernet", message)
        run.assert_called_once_with(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, text=True, timeout=8,
        )

    def test_matching_ssid_with_other_bssid_is_denied(self):
        self.network["bssids"][0]["bssid"] = "00:11:22:33:44:55"
        with self.assertRaises(PermissionError):
            assess_wireless(self.network, self.store.engagement)

    def test_expired_scope_is_denied(self):
        self.store.engagement.expires_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        with self.assertRaises(PermissionError):
            assess_wireless(self.network, self.store.engagement)

    def test_confirmed_finding_and_retest_are_persisted(self):
        self.network["authentication"] = "WEP"
        finding = assess_wireless(self.network, self.store.engagement)[0]
        self.assertEqual(finding.outcome, "confirmed")
        self.store.record(finding)
        with self.assertRaises(ValueError):
            self.store.mark_for_retest(finding.id, "Infrastructure")
        with self.assertRaises(ValueError):
            self.store.review(finding.id, "Reviewer", "verified", "Inspected scan")
        self.store.review(finding.id, "Peer reviewer", "verified", "Compared router settings with scan")
        self.store.mark_for_retest(finding.id, "Infrastructure")
        self.network["authentication"] = "WPA3-Personal"
        self.store.record(assess_wireless(self.network, self.store.engagement)[0])
        fresh = EngagementStore(self.temp.name)
        fresh.load(self.store.engagement.id)
        self.assertEqual(fresh.assessments[0].status, "verified_fixed")
        self.assertEqual(fresh.assessments[0].review_decision, "verified")
        self.assertEqual(fresh.assessments[1].outcome, "not_detected")
        self.assertIn("Infrastructure", fresh.report())

    def test_missing_observation_is_not_safe(self):
        self.network.pop("authentication")
        self.network.pop("encryption")
        results = assess_wireless(self.network, self.store.engagement)
        self.assertTrue(all(item.outcome == "inconclusive" for item in results))

    def test_invalid_scope_rejected(self):
        with self.assertRaises(ValueError):
            self.store.create("Acme", "Reviewer", "Office", "invalid", self.expiry)
        with self.assertRaises(ValueError):
            self.store.create("Acme", "Reviewer", "Office", "aa:bb:cc:dd:ee:ff", "2027-01-01")

    def test_coverage_and_handoff_do_not_grant_authorization(self):
        coverage = self.store.coverage()["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(coverage["wireless.wps"], "not_tested")
        self.assertTrue(self.store.handoff()["not_authorization"])
        self.assertNotIn("operator", self.store.handoff())
        for item in assess_wireless(self.network, self.store.engagement):
            self.store.record(item)
        coverage = self.store.coverage()["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(coverage["wireless.tkip"], "not_detected")
        self.assertEqual(coverage["wireless.wps"], "not_tested")

    def test_rejected_finding_cannot_be_marked_for_retest(self):
        self.network["authentication"] = "WEP"
        finding = assess_wireless(self.network, self.store.engagement)[0]
        self.store.record(finding)
        self.store.review(finding.id, "Other reviewer", "rejected", "Router setting differs")
        with self.assertRaises(ValueError):
            self.store.mark_for_retest(finding.id, "Infrastructure")

    def test_multi_asset_scope_does_not_authorize_cross_pair(self):
        self.store.add_target("Guest", "00:11:22:33:44:55")
        guest = {"ssid": "Guest", "authentication": "WPA2-Personal",
                 "encryption": "CCMP",
                 "bssids": [{"bssid": "00:11:22:33:44:55"}]}
        self.assertTrue(self.store.engagement.permits(guest))
        guest["bssids"][0]["bssid"] = "aa:bb:cc:dd:ee:ff"
        self.assertFalse(self.store.engagement.permits(guest))
        self.assertEqual(len(self.store.plan), 6)
        self.assertEqual(len(self.store.handoff()["targets"]), 2)

    def test_exclusion_removes_plan_and_handoff_scope(self):
        self.store.add_target("Guest", "00:11:22:33:44:55")
        self.store.exclude_bssid("00:11:22:33:44:55")
        self.assertNotIn("00:11:22:33:44:55", self.store.handoff()["targets"]["Guest"])
        self.assertEqual(len(self.store.plan), 3)
        self.assertNotIn("00:11:22:33:44:55", self.store.coverage())
        with self.assertRaises(PermissionError):
            self.store.record(Assessment(
                "wireless.tkip", "Guest", "00:11:22:33:44:55", "confirmed", "No longer in scope"
            ))

    def test_plan_persists_blocked_check_and_retry(self):
        self.network.pop("encryption")
        self.store.record(assess_wireless(self.network, self.store.engagement)[1])
        key = "AA:BB:CC:DD:EE:FF/wireless.cipher"
        self.assertEqual(self.store.plan[key]["status"], "blocked")
        previous_revision = self.store.plan_revision
        loaded = EngagementStore(self.temp.name)
        loaded.load(self.store.engagement.id)
        self.assertEqual(loaded.plan_revision, previous_revision)
        self.network["encryption"] = "CCMP"
        loaded.record(assess_wireless(self.network, loaded.engagement)[1])
        self.assertEqual(loaded.plan[key]["status"], "completed")
        self.assertGreater(loaded.plan_revision, previous_revision)

    def test_multiple_authorized_bssids_are_assessed(self):
        self.store.add_target("Office", "00:11:22:33:44:55")
        self.network["bssids"].append({"bssid": "00:11:22:33:44:55"})
        observations = assess_wireless(self.network, self.store.engagement)
        self.assertEqual({o.bssid for o in observations},
                         {"AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55"})
        self.assertEqual(len(observations), 6)

    def test_old_engagement_without_target_map_loads_as_single_pair(self):
        path = Path(self.temp.name) / f"{self.store.engagement.id}.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["engagement"].pop("targets")
        payload["engagement"].pop("excluded_bssids")
        payload.pop("plan")
        payload.pop("plan_revision")
        path.write_text(json.dumps(payload), encoding="utf-8")
        loaded = EngagementStore(self.temp.name)
        loaded.load(self.store.engagement.id)
        self.assertTrue(loaded.engagement.permits(self.network))
        self.assertEqual(len(loaded.plan), 3)


if __name__ == "__main__":
    unittest.main()
