import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from core.engagement import EngagementStore
from core.hibp_checker import HIBPChecker
from core.saved_wifi_audit import (
    assess_password_breach, assess_wifi_credential, list_saved_profiles,
    read_saved_passphrase, review_passphrase,
)


PROFILES = """Profiles on interface Wi-Fi:
    All User Profile     : Office WiFi
    All User Profile     : Guest
"""
DETAIL = """Profile Office WiFi
    Security key         : Present
    Key Content          : RepeatedPassword123!
"""


class SavedWifiAuditTests(unittest.TestCase):
    @patch("core.saved_wifi_audit.subprocess.run")
    def test_reads_only_selected_saved_profile_without_modifying_wifi(self, run):
        run.side_effect = [
            SimpleNamespace(returncode=0, stdout=PROFILES),
            SimpleNamespace(returncode=0, stdout=PROFILES),
            SimpleNamespace(returncode=0, stdout=DETAIL),
        ]
        self.assertEqual(list_saved_profiles(), ["Office WiFi", "Guest"])
        self.assertEqual(read_saved_passphrase("Office WiFi"), "RepeatedPassword123!")
        self.assertEqual(run.call_args_list[2].args[0],
                         ["netsh", "wlan", "show", "profile", "name=Office WiFi", "key=clear"])
        self.assertTrue(all("delete" not in call.args[0] and "connect" not in call.args[0]
                            for call in run.call_args_list))

    @patch("core.saved_wifi_audit.subprocess.run")
    def test_rejects_unsaved_profile_before_asking_for_key(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout=PROFILES)
        with self.assertRaises(ValueError):
            read_saved_passphrase("Nearby stranger's WiFi")
        run.assert_called_once()

    @patch("core.saved_wifi_audit.subprocess.run")
    def test_missing_or_unreadable_key_is_unknown(self, run):
        run.side_effect = [
            SimpleNamespace(returncode=0, stdout=PROFILES),
            SimpleNamespace(returncode=0, stdout="Security key : Present\n"),
        ]
        self.assertIsNone(read_saved_passphrase("Office WiFi"))
        run.side_effect = [SimpleNamespace(returncode=0, stdout=PROFILES),
                           SimpleNamespace(returncode=1, stdout="")]
        with self.assertRaises(RuntimeError):
            read_saved_passphrase("Office WiFi")

    def test_review_flags_weak_patterns_without_echoing_password(self):
        password = "OfficeWiFiPassword123!"
        review = review_passphrase(password, "Office WiFi")
        self.assertEqual(review.verdict, "Needs improvement")
        self.assertTrue(any("network name" in reason for reason in review.reasons))
        self.assertNotIn(password, repr(review))
        self.assertNotIn(password, "\n".join(review.reasons + review.fixes))
        self.assertIn("WPA3", "\n".join(review.fixes))

    def test_long_passphrase_is_not_misrepresented_as_proven_secure(self):
        review = review_passphrase("cloudMapleRiverPebbleOrchid", "Office")
        self.assertIn("not proof of safety", review.verdict)
        generated_hex = review_passphrase("a3f72d8c1e0b4f696cb281ac530b1d8f4a07c99b65d03ef084bb2ce190dc5f78")
        self.assertFalse(generated_hex.reasons)

    def test_redacted_breach_proof_is_reviewable_but_not_wifi_recovery(self):
        with tempfile.TemporaryDirectory() as root:
            store = EngagementStore(root)
            expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            store.create("Customer", "Assessor", "Office WiFi", "AA:BB:CC:DD:EE:FF", expiry)
            network = {"ssid": "Office WiFi", "authentication": "WPA2-Personal",
                       "bssids": [{"bssid": "aa:bb:cc:dd:ee:ff"}]}
            secret = "OfficeWiFiPassword123!"
            checker = Mock()
            checker.check_password.return_value = (427, "Found")
            results = assess_wifi_credential(secret, network, store.engagement,
                                              "AA:BB:CC:DD:EE:FF", "owner_entered", checker)
            self.assertEqual([item.outcome for item in results], ["confirmed", "confirmed"])
            for result in results:
                store.record(result)
            serialized = (Path(root) / f"{store.engagement.id}.json").read_text(encoding="utf-8")
            self.assertNotIn(secret, serialized + store.report() + json.dumps(store.handoff()))
            self.assertIn("Not recovered from Wi-Fi traffic", store.report())
            self.assertIn("Observed findings awaiting review: 2", store.report())
            store.review(results[1].id, "Independent reviewer", "verified", "Compared HIBP result")
            self.assertIn("Peer-reviewed open findings (reviewer identity self-declared): 1", store.report())
            self.assertEqual(store.coverage()["AA:BB:CC:DD:EE:FF"]["wireless.credential_breach"],
                             "confirmed")
            replacement = assess_wifi_credential(
                secret, network, store.engagement, "AA:BB:CC:DD:EE:FF", "owner_entered", checker
            )[1]
            store.record(replacement)
            self.assertIn("Peer-reviewed open findings (reviewer identity self-declared): 0", store.report())
            store.review(replacement.id, "Independent reviewer", "verified", "Rechecked HIBP result")
            self.assertIn("Peer-reviewed open findings (reviewer identity self-declared): 1", store.report())

    def test_no_lookup_or_scope_cannot_claim_breach(self):
        with tempfile.TemporaryDirectory() as root:
            store = EngagementStore(root)
            expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            store.create("Customer", "Assessor", "Office", "AA:BB:CC:DD:EE:FF", expiry)
            network = {"ssid": "Office", "authentication": "WPA2-Personal",
                       "bssids": [{"bssid": "aa:bb:cc:dd:ee:ff"}]}
            no_lookup = assess_wifi_credential("longrandompassphrasewords", network,
                                               store.engagement, "AA:BB:CC:DD:EE:FF", "owner_entered")
            self.assertEqual(len(no_lookup), 1)
            self.assertEqual(no_lookup[0].outcome, "not_detected")
            checker = Mock()
            checker.check_password.return_value = (-1, "Unavailable")
            unavailable = assess_wifi_credential("a-password", network, store.engagement,
                                                  "AA:BB:CC:DD:EE:FF", "owner_entered", checker)
            self.assertEqual(unavailable[1].outcome, "inconclusive")
            checker.check_password.return_value = (0, "No match")
            clear = assess_wifi_credential("a-password", network, store.engagement,
                                           "AA:BB:CC:DD:EE:FF", "owner_entered", checker)
            self.assertEqual(clear[1].outcome, "not_detected")
            self.assertIn("not proof of safety", clear[1].evidence)
            with self.assertRaises(PermissionError):
                assess_wifi_credential("a-password", network, store.engagement,
                                       "00:11:22:33:44:55", "owner_entered", checker)
            with self.assertRaises(ValueError):
                assess_wifi_credential("a-password", network, store.engagement,
                                       "AA:BB:CC:DD:EE:FF", "saved_on_this_pc", checker,
                                       profile_name="Other")

    def test_verified_candidate_breach_lookup_is_redacted_and_classified(self):
        secret = "RecoveredLabPassword123!"
        checker = Mock()
        checker.check_password.return_value = (427, "Found")
        confirmed = assess_password_breach(
            secret, "Owned lab", "AA:BB:CC:DD:EE:FF", checker
        )
        self.assertEqual(confirmed.outcome, "confirmed")
        self.assertIn("427 occurrence(s)", confirmed.evidence)
        self.assertNotIn(secret, repr(confirmed))
        checker.check_password.assert_called_once_with(secret)

        checker.check_password.return_value = (0, "No match")
        not_detected = assess_password_breach(
            secret, "Owned lab", "AA:BB:CC:DD:EE:FF", checker
        )
        self.assertEqual(not_detected.outcome, "not_detected")
        self.assertIn("not proof of safety", not_detected.evidence)

        checker.check_password.return_value = (-1, "Unavailable")
        unknown = assess_password_breach(secret, "Owned lab", "AA:BB:CC:DD:EE:FF", checker)
        self.assertEqual(unknown.outcome, "inconclusive")
        self.assertNotIn(secret, unknown.evidence)

    @patch("core.hibp_checker.urllib.request.urlopen")
    def test_breach_lookup_sends_hash_prefix_only(self, urlopen):
        password = "DummyDemoPassword123!"
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        urlopen.return_value.__enter__.return_value.read.return_value = (
            f"{digest[5:]}:42\n".encode("ascii")
        )
        count, _ = HIBPChecker().check_password(password)
        self.assertEqual(count, 42)
        self.assertEqual(urlopen.call_args.args[0].full_url,
                         f"https://api.pwnedpasswords.com/range/{digest[:5]}")
        self.assertNotIn(password, urlopen.call_args.args[0].full_url)
        urlopen.return_value.__enter__.return_value.read.assert_called_once_with(1_000_001)


if __name__ == "__main__":
    unittest.main()
