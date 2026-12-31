import hashlib
import hmac
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from core.engagement import EngagementStore
from core.offline_pmkid import (
    MAX_CAPTURE_BYTES, MAX_WORDLIST_BYTES, load_pmkid_record, verify_offline_pmkid,
    verify_record,
)


class OfflinePMKIDTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = EngagementStore(self.root / "records")
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self.store.create("Owned test AP", "Operator", "IEEE", "00:11:22:33:44:55", expiry)
        self.network = {
            "ssid": "IEEE", "authentication": "WPA2-Personal",
            "bssids": [{"bssid": "00:11:22:33:44:55"}],
        }
        # Published WPA-PSK test vector: password="password", SSID="IEEE".
        known_pmk = bytes.fromhex(
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        )
        self.assertEqual(
            hashlib.pbkdf2_hmac("sha1", b"password", b"IEEE", 4096, 32), known_pmk
        )
        ap = bytes.fromhex("001122334455")
        client = bytes.fromhex("66778899aabb")
        pmkid = hmac.new(known_pmk, b"PMK Name" + ap + client, hashlib.sha1).digest()[:16]
        self.capture = self.root / "single.22000"
        self.capture.write_text(
            f"WPA*01*{pmkid.hex()}*{ap.hex()}*{client.hex()}*49454545***\n",
            encoding="ascii",
        )
        self.wordlist = self.root / "candidates.txt"
        self.wordlist.write_text("differentkey\npassword\n", encoding="utf-8")

    def test_weak_key_is_recovered_but_not_persisted(self):
        proof = verify_offline_pmkid(self.capture, self.wordlist,
                                     self.network, self.store.engagement)
        self.assertEqual(proof.status, "matched")
        self.assertEqual(proof.attempts, 2)
        self.assertEqual(proof.password, "password")
        self.assertNotIn("password", repr(proof))
        assessment = proof.assessment()
        self.assertEqual(assessment.outcome, "confirmed")
        self.store.record(assessment)
        stored = (self.store.root / f"{self.store.engagement.id}.json").read_text(encoding="utf-8")
        self.assertNotIn('"password"', stored)
        self.assertNotIn("password", assessment.evidence)
        self.assertIn(proof.sha256, stored)
        self.assertIn("awaiting review", self.store.report())

    def test_wrong_or_bounded_candidates_never_claim_secure(self):
        self.wordlist.write_text("differentkey\n", encoding="utf-8")
        proof = verify_offline_pmkid(self.capture, self.wordlist,
                                     self.network, self.store.engagement)
        self.assertEqual(proof.status, "not_found")
        self.assertEqual(proof.assessment().outcome, "inconclusive")
        self.assertIn("does not establish a secure key", proof.assessment().evidence)
        self.wordlist.write_bytes(b"x" * (MAX_WORDLIST_BYTES + 1))
        with self.assertRaises(ValueError):
            verify_offline_pmkid(self.capture, self.wordlist, self.network, self.store.engagement)

    def test_prepared_candidates_verify_without_an_intermediate_file(self):
        record = load_pmkid_record(self.capture)
        proof = verify_record(record, None, self.network, self.store.engagement,
                              candidates=["differentkey", "password"])
        self.assertEqual(proof.status, "matched")
        self.assertEqual(proof.attempts, 2)

    def test_scope_auth_and_cancel_are_enforced_before_guesses(self):
        self.network["bssids"][0]["bssid"] = "aa:bb:cc:dd:ee:ff"
        with patch("core.offline_pmkid.hashlib.pbkdf2_hmac") as expensive:
            with self.assertRaises(PermissionError):
                verify_offline_pmkid(self.capture, self.wordlist, self.network, self.store.engagement)
            expensive.assert_not_called()
        self.network["bssids"][0]["bssid"] = "00:11:22:33:44:55"
        self.network["authentication"] = "WPA3-Personal"
        with self.assertRaises(ValueError):
            verify_offline_pmkid(self.capture, self.wordlist, self.network, self.store.engagement)
        self.network["authentication"] = "WPA2-Personal"
        cancelled = threading.Event()
        cancelled.set()
        proof = verify_offline_pmkid(self.capture, self.wordlist,
                                     self.network, self.store.engagement, cancelled)
        self.assertEqual(proof.status, "cancelled")
        with self.assertRaises(ValueError):
            proof.assessment()

    def test_rejects_oversized_and_wrong_format_record(self):
        self.capture.write_bytes(b"a" * (MAX_CAPTURE_BYTES + 1))
        with self.assertRaises(ValueError):
            load_pmkid_record(self.capture)
        self.capture.write_text("WPA*02*not-a-pmkid***", encoding="ascii")
        with self.assertRaises(ValueError):
            load_pmkid_record(self.capture)


if __name__ == "__main__":
    unittest.main()
