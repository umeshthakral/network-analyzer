"""Bounded offline verification of a supplied WPA2-Personal PMKID record."""

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.engagement import Assessment
from core.network_utils import normalize_mac


MAX_CAPTURE_BYTES = 16_384
MAX_WORDLIST_BYTES = 1_000_000
MAX_CANDIDATES = 5_000


@dataclass(frozen=True)
class PMKIDRecord:
    ssid: str
    ssid_bytes: bytes = field(repr=False)
    bssid: str
    ap_mac: bytes = field(repr=False)
    client_mac: bytes = field(repr=False)
    pmkid: bytes = field(repr=False)
    sha256: str


@dataclass(frozen=True)
class OfflineProof:
    status: str
    ssid: str
    bssid: str
    sha256: str
    attempts: int
    password: str = field(default="", repr=False)
    source: str = "imported"

    def assessment(self):
        if self.status == "cancelled":
            raise ValueError("A cancelled check cannot be reported as a finding")
        match = self.status == "matched"
        return Assessment(
            "wireless.offline_pmkid_match", self.ssid, self.bssid,
            "confirmed" if match else "inconclusive",
            f"{self.source.capitalize()} WPA2 PMKID record SHA-256={self.sha256}; "
            f"{self.attempts} bounded offline candidate(s) checked. "
            + ("A candidate matched the PMKID record. " if match else
               "No match in this list; this does not establish a secure key. ")
            + "Capture origin and current AP configuration require independent validation.",
            "Rotate the shared key, update clients, use WPA3 where supported and disable WPS."
            if match else "",
            "HIGH" if match else "INFO",
        )


def load_pmkid_record(path):
    """Accept exactly one hc22000 WPA*01 record; never execute or modify it."""
    with Path(path).open("rb") as handle:
        payload = handle.read(MAX_CAPTURE_BYTES + 1)
    if len(payload) > MAX_CAPTURE_BYTES:
        raise ValueError("Capture record exceeds the size limit")
    try:
        fields = payload.decode("ascii").strip().split("*")
        if (len(fields) != 9 or fields[:2] != ["WPA", "01"]
                or fields[6:] != ["", "", ""]):
            raise ValueError("Only a single WPA*01 PMKID record is supported")
        if not re.fullmatch(r"[0-9a-fA-F]{32}", fields[2]):
            raise ValueError("Invalid PMKID")
        if not all(re.fullmatch(r"[0-9a-fA-F]{12}", mac) for mac in fields[3:5]):
            raise ValueError("Invalid AP or client MAC")
        if not re.fullmatch(r"[0-9a-fA-F]{2,64}", fields[5]) or len(fields[5]) % 2:
            raise ValueError("Invalid network name encoding")
        ssid_bytes = bytes.fromhex(fields[5])
        return PMKIDRecord(
            ssid_bytes.decode("utf-8"), ssid_bytes,
            normalize_mac(fields[3]), bytes.fromhex(fields[3]),
            bytes.fromhex(fields[4]), bytes.fromhex(fields[2]),
            hashlib.sha256(payload).hexdigest(),
        )
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Unsupported or invalid WPA2 PMKID record") from None


def verify_offline_pmkid(capture_path, wordlist_path, network, engagement,
                         cancel=None, progress=None):
    """No live Wi-Fi actions. Fail closed unless the record matches scoped WPA2."""
    record = load_pmkid_record(capture_path)
    return verify_record(record, wordlist_path, network, engagement, cancel, progress)


def verify_record(record, wordlist_path, network, engagement, cancel=None, progress=None,
                  source="imported", candidates=None):
    """Verify an imported or passively observed PMKID without saving the key."""
    observed = {normalize_mac(b.get("bssid", "")) for b in network.get("bssids", [])}
    if (not engagement.permits(network)
            or record.ssid != network["ssid"]
            or record.bssid not in observed
            or record.bssid not in engagement.authorized_bssids(record.ssid)):
        raise PermissionError("PMKID does not match the active SSID/BSSID scope")
    if "wpa2" not in network.get("authentication", "").lower() or \
            "personal" not in network.get("authentication", "").lower():
        raise ValueError("Only observed WPA2-Personal networks are supported")
    if candidates is None:
        with Path(wordlist_path).open("rb") as handle:
            data = handle.read(MAX_WORDLIST_BYTES + 1)
        if len(data) > MAX_WORDLIST_BYTES:
            raise ValueError("Candidate list exceeds the 1 MB limit")
        try:
            candidates = data.decode("utf-8-sig").splitlines()
        except UnicodeError:
            raise ValueError("Candidate list must be UTF-8 text") from None
    elif not isinstance(candidates, (list, tuple)):
        raise ValueError("Candidates must be a bounded list")
    if len(candidates) > MAX_CANDIDATES:
        raise ValueError("Candidate list exceeds the 5,000-entry limit")
    attempts = 0
    for candidate in candidates:
        if cancel is not None and cancel.is_set():
            return OfflineProof("cancelled", record.ssid, record.bssid, record.sha256, attempts,
                                source=source)
        if not 8 <= len(candidate) <= 63 or not all(32 <= ord(c) <= 126 for c in candidate):
            continue
        attempts += 1
        pmk = hashlib.pbkdf2_hmac("sha1", candidate.encode("ascii"),
                                  record.ssid_bytes, 4096, dklen=32)
        pmkid = hmac.new(pmk, b"PMK Name" + record.ap_mac + record.client_mac,
                         hashlib.sha1).digest()[:16]
        if hmac.compare_digest(pmkid, record.pmkid):
            return OfflineProof("matched", record.ssid, record.bssid,
                                record.sha256, attempts, candidate, source)
        if progress is not None and attempts % 100 == 0:
            progress(attempts)
    return OfflineProof("not_found", record.ssid, record.bssid, record.sha256, attempts,
                        source=source)
