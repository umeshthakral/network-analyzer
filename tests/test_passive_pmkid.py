import hashlib
import hmac
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.engagement import EngagementStore
from core.offline_pmkid import verify_record
from core.passive_pmkid import capture_pmkid, parse_m1_pmkid


AP = "00:11:22:33:44:55"
CLIENT = "66:77:88:99:aa:bb"
PMK = bytes.fromhex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")
PMKID = hmac.new(PMK, b"PMK Name" + bytes.fromhex(AP.replace(":", ""))
                 + bytes.fromhex(CLIENT.replace(":", "")), hashlib.sha1).digest()[:16]
KDE = b"\xdd\x14\x00\x0f\xac\x04" + PMKID
KEY_BODY = (b"\x02" + (0x8a).to_bytes(2, "big") + b"\x00\x10"
            + b"\x00" * 8 + b"\x01" * 32 + b"\x00" * 16
            + b"\x00" * 8 + b"\x00" * 8 + b"\x00" * 16
            + len(KDE).to_bytes(2, "big") + KDE)
M1 = b"\x02\x03" + len(KEY_BODY).to_bytes(2, "big") + KEY_BODY


class PassivePMKIDTests(unittest.TestCase):
    def test_parser_extracts_only_m1_pmkid(self):
        record = parse_m1_pmkid(M1, AP, CLIENT, "IEEE")
        self.assertEqual(record.pmkid, PMKID)
        self.assertEqual(record.bssid, AP.upper())
        self.assertIsNone(parse_m1_pmkid(M1[:5], AP, CLIENT, "IEEE"))
        self.assertIsNone(parse_m1_pmkid(M1.replace(b"\xdd\x14", b"\xdd\x15"),
                                         AP, CLIENT, "IEEE"))

    def test_passive_observation_stays_scoped_and_can_verify_offline(self):
        with tempfile.TemporaryDirectory() as root:
            store = EngagementStore(Path(root) / "records")
            store.create("Owned lab", "Operator", "IEEE", AP,
                         (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
            network = {"ssid": "IEEE", "authentication": "WPA2-Personal",
                       "bssids": [{"bssid": AP}]}
            candidates = Path(root) / "candidates.txt"
            candidates.write_text("differentkey\npassword\n", encoding="utf-8")
            dot11 = object()
            eapol = object()

            class Packet:
                def haslayer(self, layer):
                    return layer in (dot11, eapol)

                def __getitem__(self, layer):
                    if layer is dot11:
                        return SimpleNamespace(FCfield=2, addr2=AP, addr1=CLIENT)
                    return M1

            def fake_sniff(**kwargs):
                kwargs["prn"](Packet())

            with patch("core.passive_pmkid.sniff", side_effect=fake_sniff), \
                 patch("core.passive_pmkid.capture_interfaces", return_value=["monitor0"]), \
                 patch("core.passive_pmkid.Dot11", dot11), \
                 patch("core.passive_pmkid.EAPOL", eapol):
                record = capture_pmkid("monitor0", network, store.engagement, timeout=1)
            proof = verify_record(record, candidates, network, store.engagement,
                                  source="passively observed")
            self.assertEqual(proof.password, "password")
            self.assertNotIn("password", proof.assessment().evidence)
            self.assertIn("Passively observed", proof.assessment().evidence)

    def test_other_access_point_is_not_observed(self):
        with tempfile.TemporaryDirectory() as root:
            store = EngagementStore(Path(root) / "records")
            store.create("Owned lab", "Operator", "IEEE", AP,
                         (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
            network = {"ssid": "IEEE", "authentication": "WPA2-Personal",
                       "bssids": [{"bssid": AP}]}
            stop = threading.Event()
            dot11, eapol = object(), object()

            class OtherPacket:
                def haslayer(self, _layer):
                    return True

                def __getitem__(self, layer):
                    if layer is dot11:
                        return SimpleNamespace(FCfield=2, addr2=CLIENT, addr1=AP)
                    return M1

            def fake_sniff(**kwargs):
                kwargs["prn"](OtherPacket())
                stop.set()

            with patch("core.passive_pmkid.sniff", side_effect=fake_sniff), \
                 patch("core.passive_pmkid.capture_interfaces", return_value=["monitor0"]), \
                 patch("core.passive_pmkid.Dot11", dot11), \
                 patch("core.passive_pmkid.EAPOL", eapol):
                self.assertIsNone(capture_pmkid(
                    "monitor0", network, store.engagement, timeout=1, cancel=stop
                ))


if __name__ == "__main__":
    unittest.main()
